//! Serves one queue's reads, writes and flushes of a raw image through io_uring, straight between
//! the image's file and guest memory.
//!
//! Every read and write is served here, as imago's must not run beside them. To align a write, imago
//! can write back sectors around it that it read before, and it only holds up its own writes to them
//! meanwhile.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use io_uring::{IoUring, opcode, squeue, types};
use utils::eventfd::{EFD_NONBLOCK, EventFd};
use virtio_bindings::virtio_blk::{VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK};
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use super::worker::RequestHeader;
use super::{QUEUE_SIZE, SECTOR_SIZE};

const BOUNCE_BUFFER_SIZE: usize = 256 * 1024;

/// A range of guest memory, as a descriptor has it.
pub(super) type Buffer = (GuestAddress, u32);

pub(super) struct Uring {
    ring: IoUring,
    completion_evt: EventFd,
    file: Arc<File>,
    capacity: u64,
    // The alignment that direct I/O needs of a buffer's address and length.
    buffer_align: usize,
    requests: Vec<Option<Request>>,
    free_slots: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Operation {
    Read,
    Write,
    Flush,
}

struct Request {
    head_index: u16,
    operation: Operation,
    data_len: usize,
    status_addr: GuestAddress,
    // The part of the data that is still to be transferred.
    offset: u64,
    iovecs: Vec<libc::iovec>,
}

// SAFETY: the iovecs point into guest memory, which the worker keeps mapped while it has the ring.
unsafe impl Send for Request {}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct InvalidRequest;

impl Uring {
    pub(super) fn new(
        file: Arc<File>,
        capacity: u64,
        req_align: usize,
        mem_align: usize,
    ) -> io::Result<Self> {
        if !(SECTOR_SIZE as usize).is_multiple_of(req_align) {
            return Err(io::Error::other(format!(
                "the image can only be accessed in blocks of {req_align} bytes"
            )));
        }
        let depth = usize::from(QUEUE_SIZE);
        let ring = IoUring::new(depth as u32)?;
        let completion_evt = EventFd::new(EFD_NONBLOCK)?;
        ring.submitter()
            .register_eventfd(completion_evt.as_raw_fd())?;
        Ok(Self {
            ring,
            completion_evt,
            file,
            capacity,
            buffer_align: mem_align,
            requests: (0..depth).map(|_| None).collect(),
            free_slots: (0..depth).collect(),
        })
    }

    pub(super) fn completion_evt(&self) -> &EventFd {
        &self.completion_evt
    }

    /// Queues a request for `submit` to hand to the kernel, or returns its used length if it was
    /// served at once.
    pub(super) fn push(
        &mut self,
        mem: &GuestMemoryMmap,
        head_index: u16,
        operation: Operation,
        sector: u64,
        readable: &[Buffer],
        writable: &[Buffer],
    ) -> Result<Option<u32>, InvalidRequest> {
        let status_offset = total_len(writable).checked_sub(1).ok_or(InvalidRequest)?;
        let (status_addr, _) = *split(writable, status_offset, 1)
            .first()
            .ok_or(InvalidRequest)?;
        let data = match operation {
            Operation::Read => split(writable, 0, status_offset),
            Operation::Write => split(readable, size_of::<RequestHeader>(), usize::MAX),
            Operation::Flush => Vec::new(),
        };
        let data_len = data.iter().map(|&(_, len)| len).sum::<usize>();
        let offset = match operation {
            Operation::Flush => 0,
            _ => self.check_range(sector, data_len)?,
        };

        let mut iovecs = Vec::with_capacity(data.len());
        for &(addr, len) in &data {
            let slice = mem.get_slice(addr, len).map_err(|_| InvalidRequest)?;
            iovecs.push(libc::iovec {
                iov_base: slice.ptr_guard_mut().as_ptr().cast(),
                iov_len: len,
            });
        }
        let request = Request {
            head_index,
            operation,
            data_len,
            status_addr,
            offset,
            iovecs,
        };
        // A driver that follows the specification can't have more requests than there are slots.
        if self.is_aligned(&request.iovecs)
            && let Some(slot) = self.free_slots.pop()
        {
            self.requests[slot] = Some(request);
            self.queue_entry(slot);
            return Ok(None);
        }
        let result = match operation {
            Operation::Flush => self.file.sync_all(),
            _ => self.transfer_through_buffer(mem, operation, offset, &data),
        };
        Ok(Some(request.finish(mem, result)))
    }

    fn transfer_through_buffer(
        &self,
        mem: &GuestMemoryMmap,
        operation: Operation,
        mut offset: u64,
        data: &[(GuestAddress, usize)],
    ) -> io::Result<()> {
        let mut memory = vec![0; BOUNCE_BUFFER_SIZE + self.buffer_align];
        let start = memory.as_ptr().align_offset(self.buffer_align);
        let buffer = &mut memory[start..][..BOUNCE_BUFFER_SIZE];

        let mut data = data.to_vec();
        while !data.is_empty() {
            let mut chunk = Vec::new();
            let mut len = 0;
            data.retain_mut(|(addr, left)| {
                let taken = (*left).min(BOUNCE_BUFFER_SIZE - len);
                if taken > 0 {
                    chunk.push((*addr, len..len + taken));
                }
                len += taken;
                addr.0 += taken as u64;
                *left -= taken;
                *left > 0
            });
            if operation == Operation::Write {
                for (addr, range) in chunk {
                    mem.read_slice(&mut buffer[range], addr)
                        .map_err(io::Error::other)?;
                }
                self.file.write_all_at(&buffer[..len], offset)?;
            } else {
                let read = self.file.read_at(&mut buffer[..len], offset)?;
                buffer[read..len].fill(0);
                for (addr, range) in chunk {
                    mem.write_slice(&buffer[range], addr)
                        .map_err(io::Error::other)?;
                }
            }
            offset += len as u64;
        }
        Ok(())
    }

    /// The number of requests that `submit` would hand to the kernel.
    pub(super) fn queued(&mut self) -> usize {
        self.ring.submission().len()
    }

    /// Hands the kernel the requests queued since the last time.
    pub(super) fn submit(&mut self) {
        while !self.ring.submission().is_empty() {
            if let Err(e) = self.ring.submit()
                && !is_transient(&e)
            {
                error!("failed to submit to io_uring: {e}");
                return;
            }
        }
    }

    /// Writes the status of each request that completed, and returns the used length for its head.
    pub(super) fn take_completed(&mut self, mem: &GuestMemoryMmap) -> Vec<(u16, u32)> {
        let _ = self.completion_evt.read();
        let results: Vec<_> = self
            .ring
            .completion()
            .map(|entry| (entry.user_data() as usize, entry.result()))
            .collect();
        let mut used = Vec::with_capacity(results.len());
        for (slot, result) in results {
            let request = self.requests[slot].as_mut().unwrap();
            let Some(result) = request.advance(result) else {
                self.queue_entry(slot);
                continue;
            };
            used.push((request.head_index, request.finish(mem, result)));
            self.requests[slot] = None;
            self.free_slots.push(slot);
        }
        self.submit();
        used
    }

    /// Waits until the kernel no longer uses guest memory.
    pub(super) fn drain(&mut self, mem: &GuestMemoryMmap) -> Vec<(u16, u32)> {
        let mut used = Vec::new();
        while self.free_slots.len() < self.requests.len() {
            if let Err(e) = self.ring.submit_and_wait(1)
                && !is_transient(&e)
            {
                error!("failed to wait for io_uring: {e}");
                break;
            }
            used.extend(self.take_completed(mem));
        }
        used
    }

    fn check_range(&self, sector: u64, len: usize) -> Result<u64, InvalidRequest> {
        let offset = sector.checked_mul(SECTOR_SIZE).ok_or(InvalidRequest)?;
        let end = offset.checked_add(len as u64).ok_or(InvalidRequest)?;
        if !(len as u64).is_multiple_of(SECTOR_SIZE) || end > self.capacity {
            return Err(InvalidRequest);
        }
        Ok(offset)
    }

    fn is_aligned(&self, iovecs: &[libc::iovec]) -> bool {
        self.buffer_align == 1
            || iovecs.iter().all(|iovec| {
                (iovec.iov_base as usize).is_multiple_of(self.buffer_align)
                    && iovec.iov_len.is_multiple_of(SECTOR_SIZE as usize)
            })
    }

    fn queue_entry(&mut self, slot: usize) {
        let request = self.requests[slot].as_ref().unwrap();
        let entry = request
            .entry(types::Fd(self.file.as_raw_fd()))
            .user_data(slot as u64);
        // SAFETY: the file, the iovecs in their slot and the guest memory they point to are kept
        // until the request completes.
        // The ring has an entry for each slot, so there is always room.
        unsafe { self.ring.submission().push(&entry) }.unwrap();
    }
}

impl Request {
    fn entry(&self, fd: types::Fd) -> squeue::Entry {
        let (iovecs, count) = (self.iovecs.as_ptr(), self.iovecs.len() as u32);
        match self.operation {
            Operation::Read => opcode::Readv::new(fd, iovecs, count)
                .offset(self.offset)
                .build(),
            Operation::Write => opcode::Writev::new(fd, iovecs, count)
                .offset(self.offset)
                .build(),
            Operation::Flush => opcode::Fsync::new(fd).build(),
        }
    }

    /// Takes the kernel's result, or returns `None` if there is more to transfer.
    fn advance(&mut self, result: i32) -> Option<io::Result<()>> {
        if result < 0 {
            return Some(Err(io::Error::from_raw_os_error(-result)));
        }
        let mut transferred = result as usize;
        self.offset += transferred as u64;
        self.iovecs.retain_mut(|iovec| {
            let len = transferred.min(iovec.iov_len);
            transferred -= len;
            iovec.iov_base = iovec.iov_base.wrapping_byte_add(len);
            iovec.iov_len -= len;
            iovec.iov_len > 0
        });
        if self.iovecs.is_empty() {
            return Some(Ok(()));
        }
        if result > 0 {
            return None;
        }
        Some(match self.operation {
            // The file ends before the disk does, and what is missing reads as zeroes.
            Operation::Read => {
                for iovec in &self.iovecs {
                    // SAFETY: the iovec is a range of guest memory.
                    unsafe { iovec.iov_base.write_bytes(0, iovec.iov_len) };
                }
                Ok(())
            }
            _ => Err(io::ErrorKind::WriteZero.into()),
        })
    }

    fn finish(&self, mem: &GuestMemoryMmap, result: io::Result<()>) -> u32 {
        let (status, len) = match result {
            Ok(()) if self.operation == Operation::Read => (VIRTIO_BLK_S_OK, self.data_len),
            Ok(()) => (VIRTIO_BLK_S_OK, 0),
            Err(e) => {
                error!("error processing {:?} request: {e}", self.operation);
                (VIRTIO_BLK_S_IOERR, 0)
            }
        };
        match mem.write_obj(status as u8, self.status_addr) {
            Ok(()) => len as u32 + 1,
            Err(e) => {
                error!("Failed to write virtio block status: {e:?}");
                len as u32
            }
        }
    }
}

fn is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::ResourceBusy
    )
}

fn total_len(buffers: &[Buffer]) -> usize {
    buffers.iter().map(|&(_, len)| len as usize).sum()
}

/// Up to `len` bytes of the buffers, from `offset` on.
fn split(buffers: &[Buffer], mut offset: usize, mut len: usize) -> Vec<(GuestAddress, usize)> {
    let mut parts = Vec::with_capacity(buffers.len());
    for &(addr, size) in buffers {
        let size = size as usize;
        let skipped = offset.min(size);
        let taken = (size - skipped).min(len);
        if taken > 0 {
            parts.push((GuestAddress(addr.0.wrapping_add(skipped as u64)), taken));
        }
        offset -= skipped;
        len -= taken;
    }
    parts
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt;

    use tempfile::tempfile;

    use super::*;

    const HEADER: Buffer = (GuestAddress(0x100), 16);
    const STATUS: Buffer = (GuestAddress(0x200), 1);
    const DATA: GuestAddress = GuestAddress(0x4000);

    fn memory() -> GuestMemoryMmap {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
        mem.write_obj(u8::MAX, STATUS.0).unwrap();
        mem
    }

    fn file(content: &[u8]) -> Arc<File> {
        let file = tempfile().unwrap();
        file.write_all_at(content, 0).unwrap();
        Arc::new(file)
    }

    fn status(mem: &GuestMemoryMmap) -> u32 {
        mem.read_obj::<u8>(STATUS.0).unwrap().into()
    }

    #[test]
    fn a_write_skips_the_header_wherever_the_buffers_divide() {
        for header_len in [16, 8, 24] {
            let file = file(&[0; 2048]);
            let mem = memory();
            mem.write_slice(&[0xee; 16], HEADER.0).unwrap();
            let mut expected = [0; 2048];
            for (i, byte) in expected[512..1536].iter_mut().enumerate() {
                *byte = i as u8;
            }
            let mut request = vec![0xee; 16];
            request.extend_from_slice(&expected[512..1536]);
            let (first, second) = request.split_at(header_len);
            mem.write_slice(first, HEADER.0).unwrap();
            mem.write_slice(second, DATA).unwrap();

            let mut uring = Uring::new(file.clone(), 2048, 1, 1).unwrap();
            let readable = [(HEADER.0, first.len() as u32), (DATA, second.len() as u32)];
            uring
                .push(&mem, 7, Operation::Write, 1, &readable, &[STATUS])
                .unwrap();
            uring.submit();

            assert_eq!(uring.drain(&mem), [(7, 1)]);
            assert_eq!(status(&mem), VIRTIO_BLK_S_OK);
            let mut content = [0; 2048];
            file.read_exact_at(&mut content, 0).unwrap();
            assert_eq!(content, expected);
        }
    }

    #[test]
    fn a_read_past_the_end_of_the_file_is_filled_with_zeroes() {
        let mem = memory();
        mem.write_slice(&[0xff; 2048], DATA).unwrap();
        let mut uring = Uring::new(file(&[0x5a; 700]), 4096, 1, 1).unwrap();
        let writable = [(DATA, 512), (GuestAddress(DATA.0 + 512), 1024), STATUS];
        uring
            .push(&mem, 3, Operation::Read, 0, &[HEADER], &writable)
            .unwrap();
        uring.submit();

        assert_eq!(uring.drain(&mem), [(3, 1537)]);
        assert_eq!(status(&mem), VIRTIO_BLK_S_OK);
        let mut data = [0; 2048];
        mem.read_slice(&mut data, DATA).unwrap();
        assert!(data[..700].iter().all(|&byte| byte == 0x5a));
        assert!(data[700..1536].iter().all(|&byte| byte == 0));
        assert!(data[1536..].iter().all(|&byte| byte == 0xff));
    }

    #[test]
    fn a_failed_request_reports_an_error() {
        let read_only = Arc::new(File::open("/dev/null").unwrap());
        let mem = memory();
        let mut uring = Uring::new(read_only, 4096, 1, 1).unwrap();
        uring
            .push(
                &mem,
                5,
                Operation::Write,
                0,
                &[HEADER, (DATA, 512)],
                &[STATUS],
            )
            .unwrap();
        uring.submit();
        assert_eq!(uring.drain(&mem), [(5, 1)]);
        assert_eq!(status(&mem), VIRTIO_BLK_S_IOERR);
    }

    #[test]
    fn a_flush_completes_beside_other_requests() {
        let mem = memory();
        let mut uring = Uring::new(file(&[1; 4096]), 4096, 1, 1).unwrap();
        for head in 0..8 {
            let operation = if head % 2 == 0 {
                Operation::Flush
            } else {
                Operation::Read
            };
            let status = (GuestAddress(STATUS.0.0 + u64::from(head)), 1);
            let data = (GuestAddress(DATA.0 + u64::from(head) * 512), 512);
            let writable = match operation {
                Operation::Flush => vec![status],
                _ => vec![data, status],
            };
            uring
                .push(&mem, head, operation, 0, &[HEADER], &writable)
                .unwrap();
        }
        uring.submit();
        let mut used = uring.drain(&mem);
        used.sort_unstable();
        let expected: Vec<_> = (0..8)
            .map(|head| (head, if head % 2 == 0 { 1 } else { 513 }))
            .collect();
        assert_eq!(used, expected);
    }

    #[test]
    fn requests_the_disk_does_not_have_are_invalid() {
        let mem = memory();
        let mut uring = Uring::new(file(&[0; 4096]), 4096, 1, 1).unwrap();
        for (sector, len) in [(8, 512), (7, 1024), (u64::MAX, 512), (0, 500)] {
            let writable = [(DATA, len), STATUS];
            assert_eq!(
                uring.push(&mem, 0, Operation::Read, sector, &[HEADER], &writable),
                Err(InvalidRequest),
                "sector {sector}, {len} bytes"
            );
        }
        let outside = [(GuestAddress(0x1f000), 0x2000), STATUS];
        let mut large = Uring::new(file(&[0; 4096]), 1 << 20, 1, 1).unwrap();
        assert_eq!(
            large.push(&mem, 0, Operation::Read, 0, &[HEADER], &outside),
            Err(InvalidRequest)
        );
        assert_eq!(
            uring.push(&mem, 0, Operation::Read, 0, &[HEADER], &[]),
            Err(InvalidRequest)
        );
    }

    #[test]
    fn unaligned_buffers_transfer_exactly_their_own_sectors() {
        let mut expected: Vec<u8> = (0..1 << 20).map(|i: u32| (i / 7) as u8).collect();
        let file = file(&expected);
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x110000)]).unwrap();
        let mut uring = Uring::new(file.clone(), 1 << 20, 512, 4096).unwrap();

        // One that takes several turns of the bounce buffer, in two parts.
        let len = 2 * BOUNCE_BUFFER_SIZE + 1536;
        let offset = 3 * 512;
        let (first, second) = (GuestAddress(0x4200), GuestAddress(0x80000 + 7));
        let data: Vec<u8> = (0..len).map(|i| (i / 3) as u8 ^ 0x55).collect();
        mem.write_slice(&data[..700], first).unwrap();
        mem.write_slice(&data[700..], second).unwrap();
        let parts = [(first, 700), (second, len as u32 - 700)];
        let readable = [HEADER, parts[0], parts[1]];
        assert_eq!(
            uring.push(&mem, 0, Operation::Write, 3, &readable, &[STATUS]),
            Ok(Some(1))
        );
        expected[offset..offset + len].copy_from_slice(&data);
        let mut content = vec![0; expected.len()];
        file.read_exact_at(&mut content, 0).unwrap();
        assert!(content == expected);

        mem.write_slice(&vec![0; len - 700], second).unwrap();
        let writable = [parts[0], parts[1], STATUS];
        assert_eq!(
            uring.push(&mem, 0, Operation::Read, 3, &[HEADER], &writable),
            Ok(Some(len as u32 + 1))
        );
        let mut read = vec![0; len];
        mem.read_slice(&mut read[..700], first).unwrap();
        mem.read_slice(&mut read[700..], second).unwrap();
        assert!(read == data);
        assert_eq!(status(&mem), VIRTIO_BLK_S_OK);
    }

    #[test]
    fn a_request_without_a_slot_is_served_at_once() {
        let mem = memory();
        let mut uring = Uring::new(file(&[0x5a; 4096]), 4096, 1, 1).unwrap();
        let writable = [(DATA, 512), STATUS];
        for head in 0..QUEUE_SIZE {
            assert_eq!(
                uring.push(&mem, head, Operation::Read, 0, &[HEADER], &writable),
                Ok(None)
            );
        }
        assert_eq!(
            uring.push(&mem, 0, Operation::Read, 0, &[HEADER], &writable),
            Ok(Some(513))
        );
        assert_eq!(
            uring.push(&mem, 0, Operation::Flush, 0, &[HEADER], &[STATUS]),
            Ok(Some(1))
        );
        assert_eq!(uring.drain(&mem).len(), usize::from(QUEUE_SIZE));
    }

    #[test]
    fn an_image_with_blocks_larger_than_a_sector_is_refused() {
        assert!(Uring::new(file(&[0; 4096]), 4096, 4096, 4096).is_err());
    }
}
