use crate::virtio::descriptor_utils::{Reader, Writer};

use super::super::DeviceQueue;
#[cfg(target_os = "linux")]
use super::SECTOR_SIZE;
use super::device::{CacheType, DiskProperties};
#[cfg(target_os = "linux")]
use super::uring::{Buffer, InvalidRequest, Operation, Uring};
use crate::virtio::DescriptorChain;

use crate::virtio::InterruptTransport;
#[cfg(target_os = "linux")]
use std::fs::File;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::fd::RawFd;
use std::result;
use std::sync::Arc;
use std::thread;
use utils::epoll::{ControlOperation, Epoll, EpollEvent, EventSet};
use utils::eventfd::EventFd;
#[cfg(target_os = "windows")]
use utils::windows::AsRawFd;
use virtio_bindings::virtio_blk::*;
use vm_memory::{ByteValued, GuestMemoryMmap};

#[allow(dead_code)]
#[derive(Debug)]
pub enum RequestError {
    Discarding(io::Error),
    DiscardingToZero(io::Error),
    FlushingToDisk(io::Error),
    InvalidDataLength,
    ReadingFromDescriptor(io::Error),
    WritingToDescriptor(io::Error),
    WritingZeroes(io::Error),
    UnknownRequest,
}

/// The request header represents the mandatory fields of each block device request.
///
/// A request header contains the following fields:
///   * request_type: an u32 value mapping to a read, write or flush operation.
///   * reserved: 32 bits are reserved for future extensions of the Virtio Spec.
///   * sector: an u64 value representing the offset where a read/write is to occur.
///
/// The header simplifies reading the request from memory as all request follow
/// the same memory layout.
#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct RequestHeader {
    request_type: u32,
    _reserved: u32,
    sector: u64,
}
// Safe because RequestHeader only contains plain data.
unsafe impl ByteValued for RequestHeader {}

#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct DiscardWriteData {
    sector: u64,
    num_sectors: u32,
    flags: u32,
}
// Safe because DiscardWriteData only contains plain data.
unsafe impl ByteValued for DiscardWriteData {}

/// How many requests to queue on the ring before submitting them. A request for cached data
/// completes as it is submitted, so waiting for the rest of a full queue would leave the guest idle.
#[cfg(target_os = "linux")]
const SUBMIT_BATCH: usize = 8;

pub struct BlockQueueWorker {
    queue_index: u16,
    device_queue: DeviceQueue,
    interrupt: InterruptTransport,
    mem: GuestMemoryMmap,
    disk: Arc<DiskProperties>,
    stop_fd: EventFd,
    #[cfg(target_os = "linux")]
    uring_file: Option<Arc<File>>,
    #[cfg(target_os = "linux")]
    uring: Option<Uring>,
}

impl BlockQueueWorker {
    pub fn new(
        queue_index: u16,
        device_queue: DeviceQueue,
        interrupt: InterruptTransport,
        mem: GuestMemoryMmap,
        disk: Arc<DiskProperties>,
        stop_fd: EventFd,
    ) -> Self {
        Self {
            queue_index,
            device_queue,
            interrupt,
            mem,
            disk,
            stop_fd,
            #[cfg(target_os = "linux")]
            uring_file: None,
            #[cfg(target_os = "linux")]
            uring: None,
        }
    }

    /// Serves the queue through io_uring where it can. `file` is the raw image of the disk.
    #[cfg(target_os = "linux")]
    pub fn use_uring(&mut self, file: Arc<File>) {
        self.uring_file = Some(file);
    }

    /// Runs the worker on a thread of its own, which returns the queue when
    /// the worker is stopped.
    pub fn run(self) -> thread::JoinHandle<DeviceQueue> {
        thread::Builder::new()
            .name(format!("block worker {}", self.queue_index))
            .spawn(|| self.work())
            .unwrap()
    }

    fn work(mut self) -> DeviceQueue {
        let virtq_ev_fd = self.device_queue.event.as_raw_fd();
        let stop_ev_fd = self.stop_fd.as_raw_fd();
        let mut epoll = Epoll::new().unwrap();

        let _ = epoll.ctl(
            ControlOperation::Add,
            virtq_ev_fd,
            &EpollEvent::new(EventSet::IN, virtq_ev_fd as u64),
        );

        let _ = epoll.ctl(
            ControlOperation::Add,
            stop_ev_fd,
            &EpollEvent::new(EventSet::IN, stop_ev_fd as u64),
        );

        #[cfg(target_os = "linux")]
        let uring_ev_fd = self.start_uring();
        #[cfg(target_os = "linux")]
        if let Some(fd) = uring_ev_fd {
            let _ = epoll.ctl(
                ControlOperation::Add,
                fd,
                &EpollEvent::new(EventSet::IN, fd as u64),
            );
        }

        let mut epoll_events = vec![EpollEvent::new(EventSet::empty(), 0); 32];
        loop {
            match epoll.wait(epoll_events.len(), -1, epoll_events.as_mut_slice()) {
                Ok(ev_cnt) => {
                    for epoll_event in &epoll_events[0..ev_cnt] {
                        let source = epoll_event.fd();
                        let event_set = epoll_event.event_set();
                        match event_set {
                            EventSet::IN if source == virtq_ev_fd => {
                                if let Err(e) = self.device_queue.event.read() {
                                    error!("Failed to get queue event: {e:?}");
                                } else {
                                    self.process_virtio_queues();
                                }
                            }
                            #[cfg(target_os = "linux")]
                            EventSet::IN if Some(source) == uring_ev_fd => {
                                self.process_uring_completions(Uring::take_completed);
                            }
                            EventSet::IN if source == stop_ev_fd => {
                                debug!("stopping worker thread");
                                let _ = self.stop_fd.read();
                                #[cfg(target_os = "linux")]
                                self.process_uring_completions(Uring::drain);
                                return self.device_queue;
                            }
                            _ => {
                                log::warn!(
                                    "Received unknown event: {event_set:?} from fd: {source:?}"
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    debug!("failed to consume muxer epoll event: {e}");
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn start_uring(&mut self) -> Option<RawFd> {
        let file = self.uring_file.take()?;
        let (req_align, mem_align) = {
            let image = self.disk.file.read().unwrap();
            (image.req_align(), image.mem_align())
        };
        let capacity = self.disk.nsectors() * SECTOR_SIZE;
        match Uring::new(file, capacity, req_align, mem_align) {
            Ok(uring) => {
                let fd = uring.completion_evt().as_raw_fd();
                self.uring = Some(uring);
                Some(fd)
            }
            Err(e) => {
                warn!("io_uring isn't available, so the disk is served without it: {e}");
                None
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn process_uring_completions(
        &mut self,
        take: impl Fn(&mut Uring, &GuestMemoryMmap) -> Vec<(u16, u32)>,
    ) {
        let Some(uring) = self.uring.as_mut() else {
            return;
        };
        let used = take(uring, &self.mem);
        if used.is_empty() {
            return;
        }
        for (head_index, len) in used {
            self.add_used(head_index, len);
        }
        self.signal_used_queue();
    }

    /// Returns whether the request is complete, or `None` if it isn't one for the ring.
    #[cfg(target_os = "linux")]
    fn dispatch_to_uring(
        &mut self,
        mem: &GuestMemoryMmap,
        head: &DescriptorChain<'_>,
        header: RequestHeader,
    ) -> Option<Result<bool, InvalidRequest>> {
        let uring = self.uring.as_mut()?;
        let operation = match header.request_type {
            VIRTIO_BLK_T_IN => Operation::Read,
            VIRTIO_BLK_T_OUT => Operation::Write,
            VIRTIO_BLK_T_FLUSH if self.disk.cache_type() == CacheType::Writeback => {
                Operation::Flush
            }
            _ => return None,
        };
        let buffer = |descriptor: DescriptorChain<'_>| (descriptor.addr, descriptor.len);
        let readable: Vec<Buffer> = head.clone().into_iter().readable().map(buffer).collect();
        let writable: Vec<Buffer> = head.clone().into_iter().writable().map(buffer).collect();
        let pushed = uring.push(
            mem,
            head.index,
            operation,
            header.sector,
            &readable,
            &writable,
        );
        Some(pushed.map(|used_len| {
            if let Some(used_len) = used_len {
                self.add_used(head.index, used_len);
            }
            used_len.is_some()
        }))
    }

    fn add_used(&mut self, head_index: u16, len: u32) {
        if let Err(e) = self.device_queue.queue.add_used(&self.mem, head_index, len) {
            error!("failed to add used elements to the queue: {e:?}");
        }
    }

    fn signal_used_queue(&mut self) {
        if self
            .device_queue
            .queue
            .needs_notification(&self.mem)
            .unwrap()
            && let Err(e) = self.interrupt.try_signal_used_queue()
        {
            error!("error signalling queue: {e:?}");
        }
    }

    fn process_virtio_queues(&mut self) {
        let mem = self.mem.clone();
        loop {
            self.device_queue.queue.disable_notification(&mem).unwrap();
            while let Some(head) = self.device_queue.queue.pop(&mem) {
                if self.dispatch_request(&mem, head) {
                    self.signal_used_queue();
                }
                #[cfg(target_os = "linux")]
                if self
                    .uring
                    .as_mut()
                    .is_some_and(|uring| uring.queued() >= SUBMIT_BATCH)
                {
                    self.process_uring_completions(|uring, mem| {
                        uring.submit();
                        uring.take_completed(mem)
                    });
                }
            }
            #[cfg(target_os = "linux")]
            if let Some(uring) = self.uring.as_mut() {
                uring.submit();
            }
            if !self.device_queue.queue.enable_notification(&mem).unwrap() {
                break;
            }
        }
    }

    /// Returns whether the request is complete.
    fn dispatch_request(&mut self, mem: &GuestMemoryMmap, head: DescriptorChain<'_>) -> bool {
        let head_index = head.index;
        let mut writer = match Writer::new(mem, head.clone()) {
            Ok(writer) => writer,
            Err(e) => {
                error!("invalid descriptor chain: {e:?}");
                self.add_used(head_index, 0);
                return true;
            }
        };
        let Some(data_len) = writer.available_bytes().checked_sub(1) else {
            self.add_used(head_index, 0);
            return true;
        };
        let status_writer = writer.split_at(data_len).unwrap();
        let mut reader = match Reader::new(mem, head.clone()) {
            Ok(r) => r,
            Err(e) => {
                error!("invalid descriptor chain: {e:?}");
                self.complete_request(
                    head_index,
                    status_writer,
                    Err(RequestError::InvalidDataLength),
                );
                return true;
            }
        };
        let request_header: RequestHeader = match reader.read_obj() {
            Ok(h) => h,
            Err(e) => {
                error!("invalid request header: {e:?}");
                self.complete_request(
                    head_index,
                    status_writer,
                    Err(RequestError::ReadingFromDescriptor(e)),
                );
                return true;
            }
        };

        #[cfg(target_os = "linux")]
        match self.dispatch_to_uring(mem, &head, request_header) {
            Some(Ok(complete)) => return complete,
            Some(Err(InvalidRequest)) => {
                self.complete_request(
                    head_index,
                    status_writer,
                    Err(RequestError::InvalidDataLength),
                );
                return true;
            }
            None => {}
        }

        let result = Self::process_request(request_header, &mut reader, &mut writer, &self.disk);
        self.complete_request(head_index, status_writer, result);
        true
    }

    fn complete_request(
        &mut self,
        head_index: u16,
        mut writer: Writer,
        result: result::Result<usize, RequestError>,
    ) {
        let (status, len): (u8, usize) = match result {
            Ok(l) => (VIRTIO_BLK_S_OK.try_into().unwrap(), l),
            Err(e) => {
                error!("error processing request: {e:?}");
                (VIRTIO_BLK_S_IOERR.try_into().unwrap(), 0)
            }
        };

        let status_len = match writer.write_obj(status) {
            Ok(()) => 1,
            Err(e) => {
                error!("Failed to write virtio block status: {e:?}");
                0
            }
        };
        self.add_used(head_index, (len + status_len) as u32);
    }

    fn process_request(
        request_header: RequestHeader,
        reader: &mut Reader,
        writer: &mut Writer,
        disk: &DiskProperties,
    ) -> result::Result<usize, RequestError> {
        match request_header.request_type {
            VIRTIO_BLK_T_IN => {
                let data_len = writer.available_bytes();
                let offset = request_header
                    .sector
                    .checked_mul(512)
                    .ok_or(RequestError::InvalidDataLength)?;
                if !data_len.is_multiple_of(512) {
                    Err(RequestError::InvalidDataLength)
                } else {
                    writer
                        .write_from_at(disk, data_len, offset)
                        .map_err(RequestError::WritingToDescriptor)
                }
            }
            VIRTIO_BLK_T_OUT => {
                let data_len = reader.available_bytes();
                let offset = request_header
                    .sector
                    .checked_mul(512)
                    .ok_or(RequestError::InvalidDataLength)?;
                if !data_len.is_multiple_of(512) {
                    Err(RequestError::InvalidDataLength)
                } else {
                    reader
                        .read_to_at(disk, data_len, offset)
                        .map_err(RequestError::ReadingFromDescriptor)?;
                    Ok(0)
                }
            }
            VIRTIO_BLK_T_FLUSH => match disk.cache_type() {
                CacheType::Writeback => {
                    let diskfile = disk.file.read().unwrap();
                    diskfile.flush().map_err(RequestError::FlushingToDisk)?;
                    diskfile.sync().map_err(RequestError::FlushingToDisk)?;
                    Ok(0)
                }
                CacheType::Unsafe => Ok(0),
            },
            VIRTIO_BLK_T_GET_ID => {
                let data_len = writer.available_bytes();
                let disk_id = disk.image_id();
                if data_len < disk_id.len() {
                    Err(RequestError::InvalidDataLength)
                } else {
                    writer
                        .write_all(disk_id)
                        .map_err(RequestError::WritingToDescriptor)?;
                    Ok(disk_id.len())
                }
            }
            VIRTIO_BLK_T_DISCARD => {
                let discard_write_data: DiscardWriteData = reader
                    .read_obj()
                    .map_err(RequestError::ReadingFromDescriptor)?;
                let offset = discard_write_data
                    .sector
                    .checked_mul(512)
                    .ok_or(RequestError::InvalidDataLength)?;
                disk.file
                    .write()
                    .unwrap()
                    .discard_to_any(offset, discard_write_data.num_sectors as u64 * 512)
                    .map_err(RequestError::Discarding)?;
                Ok(0)
            }
            VIRTIO_BLK_T_WRITE_ZEROES => {
                let discard_write_data: DiscardWriteData = reader
                    .read_obj()
                    .map_err(RequestError::ReadingFromDescriptor)?;
                let offset = discard_write_data
                    .sector
                    .checked_mul(512)
                    .ok_or(RequestError::InvalidDataLength)?;
                let unmap = (discard_write_data.flags & VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP) != 0;
                if unmap {
                    disk.file
                        .write()
                        .unwrap()
                        .discard_to_zero(offset, discard_write_data.num_sectors as u64 * 512)
                        .map_err(RequestError::DiscardingToZero)?;
                } else {
                    disk.file
                        .read()
                        .unwrap()
                        .write_zeroes(offset, discard_write_data.num_sectors as u64 * 512)
                        .map_err(RequestError::WritingZeroes)?;
                }
                Ok(0)
            }
            _ => Err(RequestError::UnknownRequest),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::device::Block;
    use super::super::{DiskFormat, SyncMode};
    use super::*;
    use crate::legacy::DummyIrqChip;
    use crate::virtio::VirtioDevice;
    use crate::virtio::descriptor_utils::{DescriptorType, create_descriptor_chain};
    use crate::virtio::device::{InterruptHandler, InterruptType};
    use crate::virtio::queue::tests::VirtQueue;
    use imago::{DynStorage, FormatAccess, Storage, StorageOpenOptions, file::File, raw::Raw};
    use std::fs;
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::{Duration, Instant};
    use tempfile::NamedTempFile;
    use utils::eventfd::EFD_NONBLOCK;
    use vm_memory::{Bytes, GuestAddress};

    fn test_disk(direct_io: bool) -> DiskProperties {
        let mut backing = NamedTempFile::new().unwrap();
        backing.write_all(&[0x11; 512]).unwrap();
        backing.write_all(&[0x22; 512]).unwrap();
        let file = File::open(
            StorageOpenOptions::new()
                .filename(backing.path())
                .write(true)
                .direct(direct_io),
        )
        .unwrap();
        let raw = Raw::<Box<dyn DynStorage>>::open_image(Box::new(file), true).unwrap();
        DiskProperties::new(
            Arc::new(RwLock::new(FormatAccess::new(raw))),
            Vec::new(),
            CacheType::Unsafe,
        )
        .unwrap()
    }

    #[test]
    fn serialized_requests_keep_status_outside_data() {
        for (request_type, data_len, sector, status, used_len) in [
            (VIRTIO_BLK_T_IN, 512, 0, VIRTIO_BLK_S_OK, 513),
            (VIRTIO_BLK_T_IN, 512, u64::MAX, VIRTIO_BLK_S_IOERR, 1),
            (VIRTIO_BLK_T_IN, 511, 0, VIRTIO_BLK_S_IOERR, 1),
            (VIRTIO_BLK_T_OUT, 512, 0, VIRTIO_BLK_S_OK, 1),
            (VIRTIO_BLK_T_OUT, 512, u64::MAX, VIRTIO_BLK_S_IOERR, 1),
            (VIRTIO_BLK_T_OUT, 511, 0, VIRTIO_BLK_S_IOERR, 1),
        ] {
            let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
            let queue = VirtQueue::new(GuestAddress(0), &mem, 16);
            let data_addr = GuestAddress(0x1010);
            let status_addr = GuestAddress(0x1010 + data_len as u64);
            let descriptors = if request_type == VIRTIO_BLK_T_IN {
                vec![
                    (DescriptorType::Readable, 16),
                    (DescriptorType::Writable, (data_len + 1) as u32),
                ]
            } else {
                vec![
                    (DescriptorType::Readable, 16),
                    (DescriptorType::Readable, data_len as u32),
                    (DescriptorType::Writable, 1),
                ]
            };
            let head = create_descriptor_chain(
                &mem,
                GuestAddress(0),
                GuestAddress(0x1000),
                descriptors,
                0,
            )
            .unwrap();
            mem.write_obj(
                RequestHeader {
                    request_type,
                    sector,
                    ..Default::default()
                },
                GuestAddress(0x1000),
            )
            .unwrap();
            if request_type == VIRTIO_BLK_T_IN {
                mem.write_obj(0xaa_u8, data_addr).unwrap();
                mem.write_obj(0xff_u8, status_addr).unwrap();
            } else {
                mem.write_slice(&[0xbb; 512], data_addr).unwrap();
                mem.write_obj(0xff_u8, status_addr).unwrap();
            }
            let disk = Arc::new(test_disk(false));
            let disk_file = Arc::clone(&disk.file);
            let mut worker = BlockQueueWorker::new(
                0,
                DeviceQueue::new(
                    queue.create_queue(),
                    Arc::new(EventFd::new(EFD_NONBLOCK).unwrap()),
                ),
                InterruptTransport::new(DummyIrqChip::new().into(), "block test".into()).unwrap(),
                mem.clone(),
                disk,
                EventFd::new(EFD_NONBLOCK).unwrap(),
            );
            worker.dispatch_request(&mem, head);

            assert_eq!(mem.read_obj::<u8>(status_addr).unwrap(), status as u8);
            assert_eq!(queue.used.idx.get(), 1);
            assert_eq!(queue.used.ring[0].get().len, used_len);
            if request_type == VIRTIO_BLK_T_IN {
                assert_eq!(
                    mem.read_obj::<u8>(data_addr).unwrap(),
                    if status == VIRTIO_BLK_S_OK {
                        0x11
                    } else {
                        0xaa
                    }
                );
            } else {
                let mut data = [0u8; 512];
                disk_file.read().unwrap().read(&mut data[..], 0).unwrap();
                assert_eq!(
                    data,
                    if status == VIRTIO_BLK_S_OK {
                        [0xbb; 512]
                    } else {
                        [0x11; 512]
                    }
                );
            }
        }
    }

    #[test]
    fn sector_offset_overflow_is_rejected() {
        // 2^55 * 512 wraps to 0.
        let range = DiscardWriteData {
            sector: 1 << 55,
            num_sectors: 1,
            flags: 0,
        };
        for (request_type, sector, body) in [
            (VIRTIO_BLK_T_OUT, 1 << 55, vec![0xaa; 512]),
            (VIRTIO_BLK_T_WRITE_ZEROES, 0, range.as_slice().to_vec()),
            (VIRTIO_BLK_T_DISCARD, 0, range.as_slice().to_vec()),
        ] {
            let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
            mem.write_slice(&body, GuestAddress(0x100)).unwrap();
            let chain = create_descriptor_chain(
                &mem,
                GuestAddress(0),
                GuestAddress(0x100),
                vec![
                    (DescriptorType::Readable, body.len() as u32),
                    (DescriptorType::Writable, 1),
                ],
                0,
            )
            .unwrap();
            let mut reader = Reader::new(&mem, chain.clone()).unwrap();
            let mut writer = Writer::new(&mem, chain).unwrap();
            let disk = test_disk(false);
            let header = RequestHeader {
                request_type,
                sector,
                ..Default::default()
            };

            assert!(
                BlockQueueWorker::process_request(header, &mut reader, &mut writer, &disk).is_err()
            );
            let mut data = [0u8; 512];
            disk.file.read().unwrap().read(&mut data[..], 0).unwrap();
            assert_eq!(data, [0x11; 512]);
        }
    }

    #[derive(Default)]
    struct RecordingInterrupt {
        signalled_queues: Mutex<Vec<u16>>,
        shared_signals: Mutex<usize>,
    }

    impl RecordingInterrupt {
        fn signalled_queues(&self) -> Vec<u16> {
            self.signalled_queues.lock().unwrap().clone()
        }

        fn shared_signals(&self) -> usize {
            *self.shared_signals.lock().unwrap()
        }
    }

    impl InterruptHandler for RecordingInterrupt {
        fn try_signal(&self, interrupt: InterruptType) -> Result<(), crate::Error> {
            match interrupt {
                InterruptType::UsedQueue(Some(queue_index)) => {
                    self.signalled_queues.lock().unwrap().push(queue_index);
                }
                _ => *self.shared_signals.lock().unwrap() += 1,
            }
            Ok(())
        }
    }

    fn wait_for(message: &str, condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(Instant::now() < deadline, "{message}");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn submit_read(
        mem: &GuestMemoryMmap,
        queue: &VirtQueue,
        dtable_addr: GuestAddress,
        buf_addr: GuestAddress,
        sector: u64,
    ) {
        create_descriptor_chain(
            mem,
            dtable_addr,
            buf_addr,
            vec![
                (DescriptorType::Readable, 16),
                (DescriptorType::Writable, 513),
            ],
            0,
        )
        .unwrap();
        mem.write_obj(
            RequestHeader {
                request_type: VIRTIO_BLK_T_IN,
                sector,
                ..Default::default()
            },
            buf_addr,
        )
        .unwrap();
        queue.avail.ring[0].set(0);
        queue.avail.idx.set(1);
    }

    fn submit_write(
        mem: &GuestMemoryMmap,
        queue: &VirtQueue,
        dtable_addr: GuestAddress,
        buf_addr: GuestAddress,
        sector: u64,
        data: u8,
    ) {
        create_descriptor_chain(
            mem,
            dtable_addr,
            buf_addr,
            vec![
                (DescriptorType::Readable, 16),
                (DescriptorType::Readable, 512),
                (DescriptorType::Writable, 1),
            ],
            0,
        )
        .unwrap();
        mem.write_obj(
            RequestHeader {
                request_type: VIRTIO_BLK_T_OUT,
                sector,
                ..Default::default()
            },
            buf_addr,
        )
        .unwrap();
        mem.write_slice(&[data; 512], GuestAddress(buf_addr.0 + 16))
            .unwrap();
        queue.avail.ring[0].set(0);
        queue.avail.idx.set(1);
    }

    #[test]
    fn each_request_is_signalled_when_it_completes() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let queue = VirtQueue::new(GuestAddress(0), &mem, 16);
        submit_read(&mem, &queue, GuestAddress(0), GuestAddress(0x1000), 0);
        queue.avail.ring[1].set(0);
        queue.avail.idx.set(2);
        let interrupts = Arc::new(RecordingInterrupt::default());
        let mut worker = BlockQueueWorker::new(
            3,
            DeviceQueue::new(
                queue.create_queue(),
                Arc::new(EventFd::new(EFD_NONBLOCK).unwrap()),
            ),
            InterruptTransport::from_handler(interrupts.clone()).for_queue(3),
            mem.clone(),
            Arc::new(test_disk(false)),
            EventFd::new(EFD_NONBLOCK).unwrap(),
        );

        worker.process_virtio_queues();

        assert_eq!(queue.used.idx.get(), 2);
        assert_eq!(interrupts.signalled_queues(), [3, 3]);
    }

    #[test]
    fn a_device_reset_while_paused_serves_requests_again() {
        let backing = NamedTempFile::new().unwrap();
        backing.as_file().set_len(0x10000).unwrap();
        let mut block = Block::new(
            "paused".to_string(),
            None,
            CacheType::Unsafe,
            backing.path().to_path_buf(),
            DiskFormat::Raw,
            false,
            false,
            SyncMode::None,
            1,
        )
        .unwrap();
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let queue = VirtQueue::new(GuestAddress(0), &mem, 16);
        let interrupt = InterruptTransport::from_handler(Arc::new(RecordingInterrupt::default()));
        let kick = Arc::new(EventFd::new(EFD_NONBLOCK).unwrap());
        let queues = vec![DeviceQueue::new(queue.create_queue(), kick.clone())];
        block
            .activate(mem.clone(), interrupt.clone(), queues)
            .unwrap();

        let paused = block.pause().unwrap();
        assert_eq!(paused.len(), 1);
        assert!(block.reset());
        block.activate(mem.clone(), interrupt, paused).unwrap();
        // A worker that was told to stop would be gone by now.
        thread::sleep(Duration::from_millis(50));
        submit_read(&mem, &queue, GuestAddress(0), GuestAddress(0x1000), 0);
        kick.write(1).unwrap();

        wait_for("the request never completed", || queue.used.idx.get() == 1);
        assert!(block.reset());
    }

    #[test]
    fn two_queues_complete_on_their_own_used_rings() {
        let backing = NamedTempFile::new().unwrap();
        backing.as_file().set_len(0x10000).unwrap();
        backing.as_file().write_all(&[0x11; 512]).unwrap();

        let mut block = Block::new(
            "two-queues".to_string(),
            None,
            CacheType::Unsafe,
            backing.path().to_path_buf(),
            DiskFormat::Raw,
            false,
            false,
            SyncMode::None,
            2,
        )
        .unwrap();

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x100000)]).unwrap();
        let queue0 = VirtQueue::new(GuestAddress(0), &mem, 16);
        let queue1 = VirtQueue::new(GuestAddress(0x2000), &mem, 16);
        let kick0 = Arc::new(EventFd::new(EFD_NONBLOCK).unwrap());
        let kick1 = Arc::new(EventFd::new(EFD_NONBLOCK).unwrap());
        let interrupts = Arc::new(RecordingInterrupt::default());
        let interrupt = InterruptTransport::from_handler(interrupts.clone());

        // Queue 0 reads sector 0, queue 1 overwrites sector 1.
        submit_read(&mem, &queue0, GuestAddress(0), GuestAddress(0x1000), 0);
        submit_write(
            &mem,
            &queue1,
            GuestAddress(0x2000),
            GuestAddress(0x3000),
            1,
            0xcc,
        );

        let queues = vec![
            DeviceQueue::new(queue0.create_queue(), kick0.clone()),
            DeviceQueue::new(queue1.create_queue(), kick1.clone()),
        ];
        block.activate(mem.clone(), interrupt, queues).unwrap();
        kick0.write(1).unwrap();
        kick1.write(1).unwrap();

        wait_for("queue 0 never completed", || queue0.used.idx.get() == 1);
        wait_for("queue 1 never completed", || queue1.used.idx.get() == 1);
        wait_for("queues were never signalled", || {
            interrupts.signalled_queues().len() == 2
        });

        assert_eq!(queue0.used.ring[0].get().len, 513);
        assert_eq!(mem.read_obj::<u8>(GuestAddress(0x1010)).unwrap(), 0x11);
        assert_eq!(
            mem.read_obj::<u8>(GuestAddress(0x1210)).unwrap(),
            VIRTIO_BLK_S_OK as u8
        );
        assert_eq!(queue1.used.ring[0].get().len, 1);
        assert_eq!(
            mem.read_obj::<u8>(GuestAddress(0x3210)).unwrap(),
            VIRTIO_BLK_S_OK as u8
        );
        let mut signalled = interrupts.signalled_queues();
        signalled.sort_unstable();
        assert_eq!(signalled, [0, 1]);
        assert_eq!(interrupts.shared_signals(), 0);

        assert!(block.reset());
        assert!(!block.is_activated());

        let disk_content = fs::read(backing.path()).unwrap();
        assert_eq!(disk_content[512..1024], [0xcc; 512]);
    }
}
