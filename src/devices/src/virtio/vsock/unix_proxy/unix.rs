use std::collections::VecDeque;
use std::fs;
use std::num::Wrapping;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::socket::{
    AddressFamily, Backlog, MsgFlags, Shutdown, SockFlag, SockType, UnixAddr, accept, bind,
    connect, listen, recv, send, shutdown, socket,
};

use super::super::defs;
use super::super::muxer::{MuxerRx, push_packet};
use super::super::packet::VsockPacket;
use super::super::proxy::{
    NewProxyType, ProxyError, ProxyRemoval, ProxyStatus, ProxyUpdate, RecvPkt,
};
use utils::epoll::EventSet;

pub type PlatformHandle = OwnedFd;

pub(crate) fn create_socket(id: u64) -> Result<PlatformHandle, ProxyError> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )
    .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;

    // macOS forces us to do this here instead of just using SockFlag::SOCK_NONBLOCK above.
    match fcntl(&fd, FcntlArg::F_GETFL) {
        Ok(flags) => match OFlag::from_bits(flags) {
            Some(flags) => {
                if let Err(e) = fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)) {
                    warn!("error switching to non-blocking: id={id}, err={e}");
                }
            }
            None => error!("invalid fd flags id={id}"),
        },
        Err(e) => error!("couldn't obtain fd flags id={id}, err={e}"),
    };

    #[cfg(target_os = "macos")]
    set_nosigpipe(&fd);

    Ok(fd)
}

#[cfg(target_os = "macos")]
fn set_nosigpipe(fd: &OwnedFd) {
    // nix doesn't provide an abstraction for SO_NOSIGPIPE, fall back to libc.
    let option_value: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            &option_value as *const _ as *const libc::c_void,
            std::mem::size_of_val(&option_value) as libc::socklen_t,
        )
    };
}

/// Marks the connection connected. Its socket is left non-blocking: the
/// guest's data is written from the device's event loop, which must not
/// wait for the host to read.
pub(crate) fn switch_to_connected(proxy: &mut super::UnixProxy) {
    proxy.status = ProxyStatus::Connected;
    match fcntl(&proxy.fd, FcntlArg::F_GETFL) {
        Ok(flags) => match OFlag::from_bits(flags) {
            Some(flags) => {
                if let Err(e) = fcntl(&proxy.fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)) {
                    warn!(
                        "error switching to non-blocking: id={}, err={}",
                        proxy.id, e
                    );
                }
            }
            None => error!("invalid fd flags id={}", proxy.id),
        },
        Err(e) => error!("couldn't obtain fd flags id={}, err={}", proxy.id, e),
    };
}

pub(crate) fn recv_to_pkt(
    proxy: &super::UnixProxy,
    pkt: &mut VsockPacket,
) -> std::io::Result<RecvPkt> {
    if let Some(buf) = pkt.buf_mut() {
        let peer_credit = proxy.peer_avail_credit();
        let max_len = std::cmp::min(buf.len(), peer_credit);

        debug!(
            "recv_to_pkt: peer_avail_credit={}, buf.len={}, max_len={}",
            proxy.peer_avail_credit(),
            buf.len(),
            max_len
        );

        if max_len == 0 {
            return Ok(RecvPkt::WaitForCredit);
        }

        match recv(
            proxy.fd.as_raw_fd(),
            &mut buf[..max_len],
            MsgFlags::MSG_DONTWAIT,
        ) {
            Ok(cnt) => {
                debug!("recv cnt={cnt}");
                if cnt > 0 {
                    debug!("recv rx_cnt={}", proxy.rx_cnt);
                    Ok(RecvPkt::Read(cnt))
                } else {
                    Ok(RecvPkt::Close)
                }
            }
            Err(Errno::EAGAIN | Errno::EINTR) => Ok(RecvPkt::Error),
            Err(e) => Err(e.into()),
        }
    } else {
        debug!("recv_pkt: pkt without buf");
        Ok(RecvPkt::BadBuffer)
    }
}

pub(crate) fn do_connect(proxy: &mut super::UnixProxy) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();

    let addr = UnixAddr::new(&proxy.path).unwrap();

    match connect(proxy.fd.as_raw_fd(), &addr) {
        Ok(()) => {
            debug!("connect: Connected");
            switch_to_connected(proxy);
        }
        Err(nix::errno::Errno::EINPROGRESS) => {
            debug!("connect: Connecting");
            proxy.status = ProxyStatus::Connecting;
        }
        Err(e) => {
            debug!("Error connecting: {e}");
        }
    }

    if proxy.status == ProxyStatus::Connecting {
        update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::IN | EventSet::OUT));
    } else {
        if proxy.status == ProxyStatus::Connected {
            update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), proxy.interest()));
            proxy.push_op_response();
        }
    }
    update
}

pub(crate) fn confirm_connect(
    proxy: &mut super::UnixProxy,
    pkt: &VsockPacket,
) -> Option<ProxyUpdate> {
    debug!(
        "confirm_connect: local_port={} peer_port={}, src_port={}, dst_port={}",
        pkt.dst_port(),
        pkt.src_port(),
        proxy.local_port,
        proxy.peer_port,
    );

    proxy.peer_buf_alloc = pkt.buf_alloc();
    proxy.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());

    proxy.local_port = pkt.dst_port();
    proxy.peer_port = pkt.src_port();

    // This response goes to the connection.
    let rx = MuxerRx::OpResponse {
        local_port: pkt.dst_port(),
        peer_port: pkt.src_port(),
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem);

    None
}

#[cfg(target_os = "macos")]
const SEND_FLAGS: MsgFlags = MsgFlags::empty();
#[cfg(target_os = "linux")]
const SEND_FLAGS: MsgFlags = MsgFlags::MSG_NOSIGNAL;

/// Resets a connection whose host socket cannot take the guest's data.
fn reset_sending(proxy: &mut super::UnixProxy) -> ProxyUpdate {
    proxy.unsent = VecDeque::new();
    proxy.push_reset();
    proxy.status = ProxyStatus::Closed;
    ProxyUpdate {
        polling: Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty())),
        remove_proxy: ProxyRemoval::Deferred,
        signal_queue: true,
        ..Default::default()
    }
}

/// Writes what the host socket takes of the unsent data.
fn flush(proxy: &mut super::UnixProxy) -> nix::Result<()> {
    while !proxy.unsent.is_empty() {
        let (front, _) = proxy.unsent.as_slices();
        match send(proxy.fd.as_raw_fd(), front, SEND_FLAGS) {
            Ok(sent) => {
                proxy.unsent.drain(..sent);
                proxy.tx_cnt += Wrapping(sent as u32);
            }
            Err(Errno::EAGAIN) => return Ok(()),
            Err(Errno::EINTR) => {}
            Err(e) => return Err(e),
        }
    }
    // A burst can leave megabytes allocated, which an idle connection
    // does not keep.
    proxy.unsent = VecDeque::new();
    Ok(())
}

/// Tells the guest how much the host has taken, once enough has been to
/// be worth telling. The guest's credit counts only what was written to
/// the host socket, so the unsent data stays within the buffer the guest
/// was given.
fn update_credit(proxy: &mut super::UnixProxy) -> bool {
    let taken = (proxy.tx_cnt - proxy.last_tx_cnt_sent).0;
    if taken == 0 || taken < proxy.peer_buf_alloc / 2 {
        return false;
    }
    debug!(
        "sending credit update: id={}, tx_cnt={}, last_tx_cnt={}",
        proxy.id, proxy.tx_cnt, proxy.last_tx_cnt_sent
    );
    proxy.last_tx_cnt_sent = proxy.tx_cnt;
    let rx = MuxerRx::CreditUpdate {
        local_port: proxy.local_port,
        peer_port: proxy.peer_port,
        fwd_cnt: proxy.tx_cnt.0,
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem);
    true
}

pub(crate) fn sendmsg(proxy: &mut super::UnixProxy, pkt: &VsockPacket) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();
    // A connection already reset takes no more data.
    if proxy.status == ProxyStatus::Closed {
        return update;
    }
    let Some(buf) = pkt.buf() else {
        debug!("sendmsg: pkt without buf");
        return update;
    };

    if proxy.unsent.len() + buf.len() > defs::CONN_TX_BUF_SIZE {
        warn!("guest sent beyond its credit, resetting: id={}", proxy.id);
        return reset_sending(proxy);
    }

    if proxy.unsent.is_empty() {
        match send(proxy.fd.as_raw_fd(), buf, SEND_FLAGS) {
            Ok(sent) => {
                proxy.tx_cnt += Wrapping(sent as u32);
                proxy.unsent.extend(&buf[sent..]);
            }
            Err(Errno::EAGAIN | Errno::EINTR) => proxy.unsent.extend(buf),
            Err(err) => {
                // The host side is gone (e.g. the peer fully closed): reset the
                // connection instead of silently dropping the guest's writes, or
                // the guest blocks once its send window fills.
                warn!("unix proxy send error: id={}, err={}", proxy.id, err);
                return reset_sending(proxy);
            }
        }
        // The rest is written as the host socket has room.
        if !proxy.unsent.is_empty() {
            update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), proxy.interest()));
        }
    } else {
        proxy.unsent.extend(buf);
    }

    update.signal_queue = update_credit(proxy);
    update
}

/// Writes the unsent data as the host socket takes it. Once it is all
/// written, a shutdown the guest asked for meanwhile goes through.
fn send_unsent(proxy: &mut super::UnixProxy) -> ProxyUpdate {
    if let Err(err) = flush(proxy) {
        warn!("unix proxy send error: id={}, err={}", proxy.id, err);
        return reset_sending(proxy);
    }
    let signal_queue = update_credit(proxy);
    if !proxy.unsent.is_empty() {
        return ProxyUpdate {
            signal_queue,
            ..Default::default()
        };
    }

    if proxy.peer_shutdown & super::uapi::VSOCK_FLAGS_SHUTDOWN_SEND != 0
        && let Err(e) = shutdown(proxy.fd.as_raw_fd(), Shutdown::Write)
    {
        debug!("error sending shutdown(Write) to socket: {e}");
    }
    if proxy.peer_shutdown == super::SHUTDOWN_MASK {
        return proxy.close();
    }
    ProxyUpdate {
        polling: Some((proxy.id, proxy.fd.as_raw_fd(), proxy.interest())),
        signal_queue,
        ..Default::default()
    }
}

pub(crate) fn push_op_request(proxy: &super::UnixProxy) -> bool {
    debug!(
        "push_op_request: id={}, local_port={} peer_port={}",
        proxy.id, proxy.local_port, proxy.peer_port
    );

    // This packet goes to the connection.
    let rx = MuxerRx::OpRequest {
        local_port: proxy.local_port,
        peer_port: proxy.peer_port,
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem)
}

pub(crate) fn process_op_response(proxy: &mut super::UnixProxy, pkt: &VsockPacket) -> ProxyUpdate {
    debug!(
        "process_op_response: id={} src_port={} dst_port={}",
        proxy.id,
        pkt.src_port(),
        pkt.dst_port()
    );

    proxy.peer_buf_alloc = pkt.buf_alloc();
    proxy.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());

    switch_to_connected(proxy);

    ProxyUpdate {
        polling: Some((proxy.id, proxy.fd.as_raw_fd(), proxy.interest())),
        ..Default::default()
    }
}

pub(crate) fn do_shutdown(proxy: &mut super::UnixProxy, pkt: &VsockPacket) {
    let recv_off = pkt.flags() & super::uapi::VSOCK_FLAGS_SHUTDOWN_RCV != 0;
    // The guest's data the host has not taken yet goes before the end of
    // the stream, which send_unsent sends once the host has it.
    let send_off =
        pkt.flags() & super::uapi::VSOCK_FLAGS_SHUTDOWN_SEND != 0 && proxy.unsent.is_empty();

    // Shutdown each direction independently: on macOS, shutdown(SHUT_RDWR) on
    // a socket whose peer already shut down its write side returns ENOTCONN,
    // and the host never sees EOF until the proxy is reaped.
    if send_off && let Err(e) = shutdown(proxy.fd.as_raw_fd(), Shutdown::Write) {
        debug!("error sending shutdown(Write) to socket: {e}");
    }
    if recv_off && let Err(e) = shutdown(proxy.fd.as_raw_fd(), Shutdown::Read) {
        debug!("error sending shutdown(Read) to socket: {e}");
    }
}

pub(crate) fn release(proxy: &mut super::UnixProxy) -> ProxyUpdate {
    debug!(
        "release: id={}, tx_cnt={}, last_tx_cnt={}",
        proxy.id, proxy.tx_cnt, proxy.last_tx_cnt_sent
    );

    // A connection that never reached Connected carries no data and is not
    // registered for polling yet, so there is nothing to reserve its id for.
    // Keeping it would leave the accepted host socket open, and its peer
    // blocked, until the reaper reclaims the proxy.
    let remove_proxy = match proxy.status {
        ProxyStatus::ReverseInit | ProxyStatus::Connecting => ProxyRemoval::Immediate,
        _ => ProxyRemoval::Deferred,
    };

    ProxyUpdate {
        remove_proxy,
        ..Default::default()
    }
}

pub(crate) fn process_event(proxy: &mut super::UnixProxy, evset: EventSet) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();

    // A hung-up stream can still contain data, including more than the guest
    // currently has buffers or credit for. Only recv() can establish EOF.
    if evset.contains(EventSet::HANG_UP)
        && !matches!(
            proxy.status,
            ProxyStatus::Connected | ProxyStatus::WaitingCreditUpdate
        )
    {
        debug!("process_event: HANG_UP");

        proxy.push_reset();

        proxy.status = ProxyStatus::Closed;
        update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()));
        update.signal_queue = true;
        update.remove_proxy = ProxyRemoval::Deferred;

        return update;
    }

    // A hang-up while the guest's data waits is answered by writing it: a
    // host that has gone fails the write, which resets the connection.
    let writing = proxy.interest().contains(EventSet::OUT);
    if writing && evset.intersects(EventSet::OUT | EventSet::HANG_UP) {
        debug!("process_event: OUT with unsent data");
        update = send_unsent(proxy);
        if proxy.status == ProxyStatus::Closed {
            return update;
        }
    }

    if evset.intersects(EventSet::IN | EventSet::HANG_UP) {
        debug!("process_event: IN");
        if proxy.status == ProxyStatus::Connected && !proxy.rx_starved {
            let (signal_queue, wait_credit) = proxy.recv_pkt();
            update.signal_queue |= signal_queue;
            update.rx_starved = proxy.rx_starved;

            if wait_credit && proxy.status != ProxyStatus::WaitingCreditUpdate {
                proxy.status = ProxyStatus::WaitingCreditUpdate;
                let rx = MuxerRx::CreditRequest {
                    local_port: proxy.local_port,
                    peer_port: proxy.peer_port,
                    fwd_cnt: proxy.tx_cnt.0,
                };
                update.push_credit_req = Some(rx);
            }

            if proxy.status == ProxyStatus::Closed {
                debug!(
                    "process_event: endpoint closed, sending reset: id={}",
                    proxy.id
                );

                proxy.push_reset();
                update.signal_queue = true;
                update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()));
                update.remove_proxy = ProxyRemoval::Deferred;
                return update;
            } else if proxy.host_read_closed
                || proxy.status == ProxyStatus::WaitingCreditUpdate
                || proxy.rx_starved
            {
                debug!("process_event: disabling read polling");
                update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), proxy.interest()));
            }
        } else {
            debug!("EventSet::IN while not connected: {:?}", proxy.status);
        }
    }

    if evset.contains(EventSet::OUT) {
        debug!("process_event: OUT");
        if proxy.status == ProxyStatus::Connecting {
            switch_to_connected(proxy);
            proxy.push_op_response();
            update.signal_queue = true;
            update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), proxy.interest()));
        } else if !writing {
            debug!("EventSet::OUT while neither connecting nor writing");
        }
    }

    update
}

pub(crate) fn as_raw_fd(proxy: &super::UnixProxy) -> RawFd {
    proxy.fd.as_raw_fd()
}

pub(crate) fn new_acceptor_proxy(
    id: u64,
    path: &Path,
    peer_port: u32,
) -> Result<super::UnixAcceptorProxy, ProxyError> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )
    .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;
    let addr = UnixAddr::new(path)
        .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;
    let bound = bind(fd.as_raw_fd(), &addr);
    let bound = if bound == Err(Errno::EADDRINUSE) && remove_stale_socket(path) {
        bind(fd.as_raw_fd(), &addr)
    } else {
        bound
    };
    bound.map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;
    let metadata = fs::symlink_metadata(path).map_err(ProxyError::CreatingSocket)?;
    let proxy = super::UnixAcceptorProxy {
        id,
        fd,
        peer_port,
        path: path.to_path_buf(),
        identity: (metadata.dev(), metadata.ino()),
    };
    // The muxer accepts one connection per event, so a burst of clients
    // waits in the backlog; any that overflow it are refused outright.
    listen(&proxy.fd, Backlog::MAXCONN)
        .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;
    Ok(proxy)
}

fn remove_stale_socket(path: &Path) -> bool {
    let Ok(original) = fs::symlink_metadata(path) else {
        return false;
    };
    if !original.file_type().is_socket() {
        return false;
    }
    let Ok(probe) = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    ) else {
        return false;
    };
    let Ok(flags) = fcntl(&probe, FcntlArg::F_GETFL) else {
        return false;
    };
    let Some(flags) = OFlag::from_bits(flags) else {
        return false;
    };
    if fcntl(&probe, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)).is_err() {
        return false;
    }
    let Ok(addr) = UnixAddr::new(path) else {
        return false;
    };
    if connect(probe.as_raw_fd(), &addr) != Err(Errno::ECONNREFUSED) {
        return false;
    }
    let Ok(current) = fs::symlink_metadata(path) else {
        return false;
    };
    original.dev() == current.dev()
        && original.ino() == current.ino()
        && fs::remove_file(path).is_ok()
}

impl Drop for super::UnixAcceptorProxy {
    fn drop(&mut self) {
        if let Ok(current) = fs::symlink_metadata(&self.path)
            && current.dev() == self.identity.0
            && current.ino() == self.identity.1
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn process_acceptor_event(
    proxy: &mut super::UnixAcceptorProxy,
    evset: EventSet,
) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();

    if evset.contains(EventSet::HANG_UP) {
        debug!("process_event: HANG_UP");
        update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()));
        update.signal_queue = true;
        update.remove_proxy = ProxyRemoval::Deferred;
        return update;
    }
    if evset.contains(EventSet::IN) {
        match accept(proxy.fd.as_raw_fd()) {
            Ok(accept_fd) => {
                // Safe because we've just obtained the FD from the `accept` call above.
                let new_fd = unsafe { OwnedFd::from_raw_fd(accept_fd) };
                // The guest can keep writing after the host side stops, and the
                // host side may be gone by then: report EPIPE, don't raise SIGPIPE.
                #[cfg(target_os = "macos")]
                set_nosigpipe(&new_fd);
                update.new_proxy = Some((
                    proxy.peer_port,
                    new_fd,
                    AddressFamily::Unix,
                    NewProxyType::Unix,
                ));
            }
            Err(e) => warn!("error accepting connection: id={}, err={}", proxy.id, e),
        };
        update.signal_queue = true;
    }
    update
}

pub(crate) fn as_raw_acceptor_fd(proxy: &super::UnixAcceptorProxy) -> RawFd {
    proxy.fd.as_raw_fd()
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};
    use std::time::{SystemTime, UNIX_EPOCH};

    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    use super::super::UnixProxy;
    use super::*;
    use crate::virtio::Queue;
    use crate::virtio::queue::VIRTQ_DESC_F_WRITE;
    use crate::virtio::queue::tests::VirtQueue;
    use crate::virtio::vsock::defs::uapi;
    use crate::virtio::vsock::muxer_rxq::MuxerRxQ;
    use crate::virtio::vsock::packet::VSOCK_PKT_HDR_SIZE;
    use crate::virtio::vsock::proxy::Proxy;

    fn socket_path(label: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("krun-{label}-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn rx_queue_refill_resumes_pending_stream_reads() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &mem, 2);
        let mut proxy = UnixProxy::new_reverse(
            1,
            3,
            620,
            1024,
            socket.into(),
            mem.clone(),
            Arc::new(Mutex::new(ring.create_queue())),
            Arc::new(Mutex::new(MuxerRxQ::new())),
        );
        proxy.status = ProxyStatus::Connected;
        proxy.peer_buf_alloc = 256;
        peer.write_all(b"payload").unwrap();

        ring.dtable[0].set(0x1000, VSOCK_PKT_HDR_SIZE as u32 + 3, VIRTQ_DESC_F_WRITE, 0);
        ring.avail.ring[0].set(0);
        ring.avail.idx.set(1);
        let update = proxy.process_event(EventSet::IN);
        assert!(update.rx_starved);
        assert!(update.signal_queue);
        assert_eq!(update.polling.unwrap().2, EventSet::empty());
        assert_eq!(ring.used.idx.get(), 1);

        ring.dtable[1].set(
            0x2000,
            VSOCK_PKT_HDR_SIZE as u32 + 32,
            VIRTQ_DESC_F_WRITE,
            0,
        );
        ring.avail.ring[1].set(1);
        ring.avail.idx.set(2);
        assert_eq!(proxy.resume_rx().unwrap().2, EventSet::IN);
        assert!(proxy.process_event(EventSet::IN).signal_queue);
        assert_eq!(ring.used.idx.get(), 2);
        let mut payload = [0; 4];
        mem.read_slice(
            &mut payload,
            GuestAddress(0x2000 + VSOCK_PKT_HDR_SIZE as u64),
        )
        .unwrap();
        assert_eq!(&payload, b"load");
    }

    const PACKET_ADDR: u64 = 0x10000;
    const RX_BUFFER_ADDR: u64 = 0x30000;
    const CHUNK: usize = 32 << 10;
    const GUEST_BUF_ALLOC: u32 = 256 << 10;

    /// The guest's end of a connection the host opened, connected, and the
    /// host's end of the socket it is carried on.
    struct Conn<'a> {
        mem: &'a GuestMemoryMmap,
        guest_tx: VirtQueue<'a>,
        guest_rx: VirtQueue<'a>,
        tx: Queue,
        posted: u16,
        rx_posted: u16,
        proxy: UnixProxy,
        host: UnixStream,
    }

    impl<'a> Conn<'a> {
        fn new(mem: &'a GuestMemoryMmap) -> Self {
            let guest_tx = VirtQueue::new(GuestAddress(0), mem, 16);
            let guest_rx = VirtQueue::new(GuestAddress(0x2000), mem, 16);
            let tx = guest_tx.create_queue();
            let (host, ours) = UnixStream::pair().unwrap();
            let proxy = UnixProxy::new_reverse(
                1,
                3,
                1024,
                2000,
                OwnedFd::from(ours),
                mem.clone(),
                Arc::new(Mutex::new(guest_rx.create_queue())),
                Arc::new(Mutex::new(MuxerRxQ::new())),
            );
            let mut c = Conn {
                mem,
                guest_tx,
                guest_rx,
                tx,
                posted: 0,
                rx_posted: 0,
                proxy,
                host,
            };
            let rsp = c.packet(uapi::VSOCK_OP_RESPONSE, 0, &[]);
            c.proxy.process_op_response(&rsp);
            assert_eq!(c.proxy.status, ProxyStatus::Connected);
            c
        }

        /// A packet the guest sends, as the device takes it off its TX
        /// queue.
        fn packet(&mut self, op: u16, flags: u32, data: &[u8]) -> VsockPacket {
            let mut hdr = [0u8; VSOCK_PKT_HDR_SIZE];
            hdr[0..8].copy_from_slice(&3u64.to_le_bytes());
            hdr[8..16].copy_from_slice(&2u64.to_le_bytes());
            hdr[16..20].copy_from_slice(&2000u32.to_le_bytes());
            hdr[20..24].copy_from_slice(&1024u32.to_le_bytes());
            hdr[24..28].copy_from_slice(&(data.len() as u32).to_le_bytes());
            hdr[28..30].copy_from_slice(&uapi::VSOCK_TYPE_STREAM.to_le_bytes());
            hdr[30..32].copy_from_slice(&op.to_le_bytes());
            hdr[32..36].copy_from_slice(&flags.to_le_bytes());
            hdr[36..40].copy_from_slice(&GUEST_BUF_ALLOC.to_le_bytes());
            self.mem
                .write_slice(&hdr, GuestAddress(PACKET_ADDR))
                .unwrap();
            self.mem
                .write_slice(data, GuestAddress(PACKET_ADDR + VSOCK_PKT_HDR_SIZE as u64))
                .unwrap();
            self.guest_tx.dtable[0].set(
                PACKET_ADDR,
                (VSOCK_PKT_HDR_SIZE + data.len()) as u32,
                0,
                0,
            );
            let size = self.guest_tx.size();
            self.guest_tx.avail.ring[(self.posted % size) as usize].set(0);
            self.posted = self.posted.wrapping_add(1);
            self.guest_tx.avail.idx.set(self.posted);
            let head = self.tx.pop(self.mem).unwrap();
            VsockPacket::from_tx_virtq_head(&head).unwrap()
        }

        /// Sends data from the guest, saying whether the proxy asked to be
        /// told when the host socket has room.
        fn send(&mut self, data: &[u8]) -> bool {
            let mut waits = false;
            for chunk in data.chunks(CHUNK) {
                let pkt = self.packet(uapi::VSOCK_OP_RW, 0, chunk);
                let update = self.proxy.sendmsg(&pkt);
                if let Some((_, _, events)) = update.polling {
                    waits |= events.contains(EventSet::OUT);
                }
            }
            waits
        }

        /// Gives the guest's RX queue a buffer, returning where it is.
        fn give_rx_buffer(&mut self) -> u64 {
            let i = self.rx_posted;
            let addr = RX_BUFFER_ADDR + u64::from(i) * 0x100;
            self.guest_rx.dtable[i as usize].set(
                addr,
                VSOCK_PKT_HDR_SIZE as u32 + 64,
                VIRTQ_DESC_F_WRITE,
                0,
            );
            self.guest_rx.avail.ring[i as usize].set(i);
            self.rx_posted += 1;
            self.guest_rx.avail.idx.set(self.rx_posted);
            addr
        }

        /// The credit updates and resets the proxy has queued for the guest.
        fn to_guest(&self) -> (Vec<u32>, usize) {
            let (mut credits, mut resets) = (Vec::new(), 0);
            while let Some(rx) = self.proxy.rxq.lock().unwrap().pop() {
                match rx {
                    MuxerRx::CreditUpdate { fwd_cnt, .. } => credits.push(fwd_cnt),
                    MuxerRx::Reset { .. } => resets += 1,
                    _ => {}
                }
            }
            (credits, resets)
        }

        /// Reads the host's end on a thread of its own until it ends. The
        /// thread polls rather than blocks in read(): on macOS, a reader
        /// blocked on a unix socket can miss its peer's shutdown.
        fn read_host(&self) -> thread::JoinHandle<Vec<u8>> {
            let mut host = self.host.try_clone().unwrap();
            host.set_nonblocking(true).unwrap();
            thread::spawn(move || {
                let mut got = Vec::new();
                let mut buf = vec![0; 64 << 10];
                loop {
                    match host.read(&mut buf) {
                        Ok(0) => return got,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1))
                        }
                        Err(e) => panic!("reading the host's end: {e}"),
                    }
                }
            })
        }

        /// Hands the proxy the socket's write readiness until done says so.
        fn drain(&mut self, done: impl Fn(&UnixProxy) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !done(&self.proxy) {
                assert!(Instant::now() < deadline, "the unsent data was not written");
                let mut fds = [PollFd::new(self.proxy.fd.as_fd(), PollFlags::POLLOUT)];
                poll(&mut fds, PollTimeout::from(100u16)).unwrap();
                self.proxy.process_event(EventSet::OUT);
            }
        }
    }

    fn same(got: Vec<u8>, want: &[u8]) {
        assert!(
            got == want,
            "the host got {} bytes of {}",
            got.len(),
            want.len()
        );
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// Runs f on a thread of its own, failing if it does not finish.
    fn within(f: impl FnOnce() + Send + 'static) {
        let (done, finished) = mpsc::channel();
        thread::spawn(move || {
            f();
            done.send(()).unwrap();
        });
        finished
            .recv_timeout(Duration::from_secs(30))
            .expect("the test did not finish: a send blocked on the host socket");
    }

    fn guest_memory() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap()
    }

    #[test]
    fn a_host_that_reads_slowly_does_not_block_the_guests_sends() {
        within(|| {
            let mem = guest_memory();
            let mut c = Conn::new(&mem);
            let data = pattern(4 << 20);

            assert!(c.send(&data), "the proxy never waited for room");
            let written = c.proxy.tx_cnt.0;
            assert!((written as usize) < data.len());
            let (credits, _) = c.to_guest();
            assert!(
                credits.iter().all(|&fwd| fwd <= written),
                "{credits:?} > {written}"
            );

            let reader = c.read_host();
            c.drain(|p| p.unsent.is_empty());
            shutdown(c.proxy.fd.as_raw_fd(), Shutdown::Write).unwrap();
            same(reader.join().unwrap(), &data);
            assert_eq!(c.proxy.tx_cnt.0 as usize, data.len());
            let (credits, _) = c.to_guest();
            let last = *credits.last().expect("a credit update");
            assert!(data.len() as u32 - last < GUEST_BUF_ALLOC / 2);
        });
    }

    #[test]
    fn a_guest_that_closes_has_its_unsent_data_written_first() {
        within(|| {
            let mem = guest_memory();
            let mut c = Conn::new(&mem);
            let data = pattern(1 << 20);

            assert!(c.send(&data));
            let close = c.packet(uapi::VSOCK_OP_SHUTDOWN, super::super::SHUTDOWN_MASK, &[]);
            let update = c.proxy.shutdown(&close);
            assert_eq!(update.polling.unwrap().2, EventSet::OUT);
            assert_eq!(c.proxy.status, ProxyStatus::Connected);
            assert_eq!(c.to_guest().1, 0, "reset before the data was written");

            let reader = c.read_host();
            c.drain(|p| p.status == ProxyStatus::Closed);
            same(reader.join().unwrap(), &data);
            assert_eq!(c.to_guest().1, 1);
        });
    }

    #[test]
    fn a_guest_that_stops_sending_ends_the_stream_after_its_unsent_data() {
        within(|| {
            let mem = guest_memory();
            let mut c = Conn::new(&mem);
            let data = pattern(1 << 20);

            assert!(c.send(&data));
            let half = c.packet(
                uapi::VSOCK_OP_SHUTDOWN,
                uapi::VSOCK_FLAGS_SHUTDOWN_SEND,
                &[],
            );
            c.proxy.shutdown(&half);

            let reader = c.read_host();
            c.drain(|p| p.unsent.is_empty());
            same(reader.join().unwrap(), &data);
            assert_eq!(c.proxy.status, ProxyStatus::Connected);
        });
    }

    #[test]
    fn a_host_that_stops_writing_still_gets_the_guests_unsent_data() {
        within(|| {
            let mem = guest_memory();
            let mut c = Conn::new(&mem);
            let data = pattern(1 << 20);

            assert!(c.send(&data));
            c.host.shutdown(std::net::Shutdown::Write).unwrap();
            let rx = c.give_rx_buffer();
            let update = c.proxy.process_event(EventSet::IN);
            assert!(c.proxy.host_read_closed);
            assert_eq!(update.polling.unwrap().2, EventSet::OUT);
            let mut hdr = [0u8; VSOCK_PKT_HDR_SIZE];
            mem.read_slice(&mut hdr, GuestAddress(rx)).unwrap();
            assert_eq!(
                u16::from_le_bytes([hdr[30], hdr[31]]),
                uapi::VSOCK_OP_SHUTDOWN
            );

            let half = c.packet(
                uapi::VSOCK_OP_SHUTDOWN,
                uapi::VSOCK_FLAGS_SHUTDOWN_SEND,
                &[],
            );
            c.proxy.shutdown(&half);
            let reader = c.read_host();
            c.drain(|p| p.unsent.is_empty());
            same(reader.join().unwrap(), &data);

            let close = c.packet(uapi::VSOCK_OP_SHUTDOWN, super::super::SHUTDOWN_MASK, &[]);
            c.proxy.shutdown(&close);
            assert_eq!(c.proxy.status, ProxyStatus::Closed);
        });
    }

    #[test]
    fn a_guest_out_of_buffers_or_credit_still_has_its_data_written() {
        within(|| {
            let mem = guest_memory();
            let mut c = Conn::new(&mem);
            let data = pattern(1 << 20);

            assert!(c.send(&data));
            (&c.host).write_all(b"reply").unwrap();

            // No RX buffers: reading stops, writing goes on.
            let update = c.proxy.process_event(EventSet::IN);
            assert!(update.rx_starved);
            assert_eq!(update.polling.unwrap().2, EventSet::OUT);
            let resumed = c.proxy.resume_rx().unwrap().2;
            assert_eq!(resumed, EventSet::IN | EventSet::OUT);

            // No credit: reading stops, writing goes on.
            c.give_rx_buffer();
            c.proxy.peer_buf_alloc = 0;
            let update = c.proxy.process_event(EventSet::IN);
            assert_eq!(c.proxy.status, ProxyStatus::WaitingCreditUpdate);
            assert_eq!(update.polling.unwrap().2, EventSet::OUT);
            let credit = c.packet(uapi::VSOCK_OP_CREDIT_UPDATE, 0, &[]);
            let update = c.proxy.update_peer_credit(&credit);
            assert_eq!(update.polling.unwrap().2, EventSet::IN | EventSet::OUT);

            let reader = c.read_host();
            c.drain(|p| p.unsent.is_empty());
            shutdown(c.proxy.fd.as_raw_fd(), Shutdown::Write).unwrap();
            same(reader.join().unwrap(), &data);
        });
    }

    #[test]
    fn a_guest_that_sends_beyond_its_credit_is_reset() {
        within(|| {
            let mem = guest_memory();
            let mut c = Conn::new(&mem);
            let chunk = pattern(CHUNK);

            let mut sent = 0;
            let update = loop {
                assert!(
                    sent < 2 * defs::CONN_TX_BUF_SIZE,
                    "the guest was never reset"
                );
                let pkt = c.packet(uapi::VSOCK_OP_RW, 0, &chunk);
                let update = c.proxy.sendmsg(&pkt);
                sent += CHUNK;
                if c.proxy.status == ProxyStatus::Closed {
                    break update;
                }
            };
            assert!(sent > defs::CONN_TX_BUF_SIZE);
            assert!(matches!(update.remove_proxy, ProxyRemoval::Deferred));
            assert_eq!(update.polling.unwrap().2, EventSet::empty());
            assert!(c.proxy.unsent.is_empty());
            assert_eq!(c.to_guest().1, 1);
        });
    }

    #[test]
    fn acceptor_replaces_stale_socket_and_cleans_up_on_drop() {
        let path = socket_path("stale");
        drop(UnixListener::bind(&path).unwrap());
        let proxy = new_acceptor_proxy(1, &path, 1234).unwrap();
        assert!(UnixStream::connect(&path).is_ok());
        drop(proxy);
        assert!(!path.exists());
    }

    #[test]
    fn acceptor_preserves_live_listener() {
        let path = socket_path("live");
        let listener = UnixListener::bind(&path).unwrap();
        assert!(new_acceptor_proxy(1, &path, 1234).is_err());
        assert!(UnixStream::connect(&path).is_ok());
        drop(listener);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn acceptor_drop_preserves_replacement_file() {
        let path = socket_path("replaced");
        let proxy = new_acceptor_proxy(1, &path, 1234).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"replacement").unwrap();
        drop(proxy);
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn full_live_backlog_does_not_block_acceptor_startup() {
        let path = socket_path("full-backlog");
        let listener = UnixListener::bind(&path).unwrap();
        listen(&listener, Backlog::new(1).unwrap()).unwrap();
        let addr = UnixAddr::new(&path).unwrap();
        let mut clients = Vec::new();
        let mut backlog_full = false;
        for _ in 0..16 {
            let client = socket(
                AddressFamily::Unix,
                SockType::Stream,
                SockFlag::SOCK_NONBLOCK,
                None,
            )
            .unwrap();
            match connect(client.as_raw_fd(), &addr) {
                Ok(()) => clients.push(client),
                Err(Errno::EAGAIN) => {
                    backlog_full = true;
                    break;
                }
                Err(e) => panic!("unexpected connect error: {e}"),
            }
        }
        assert!(backlog_full);

        let (tx, rx) = mpsc::channel();
        let probe_path = path.clone();
        let probe = thread::spawn(move || {
            tx.send(new_acceptor_proxy(1, &probe_path, 1234).is_err())
                .unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_secs(1)).unwrap());
        probe.join().unwrap();
        assert!(path.exists());
        drop(clients);
        drop(listener);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn acceptor_holds_a_burst_of_connections() {
        let path = socket_path("burst");
        let _acceptor = new_acceptor_proxy(1, &path, 1024).unwrap();
        let addr = UnixAddr::new(&path).unwrap();

        // Non-blocking, so one the backlog has no room for is refused at
        // once rather than waiting.
        let clients: Vec<_> = (0..64).map(|i| create_socket(i).unwrap()).collect();
        let refused: Vec<Errno> = clients
            .iter()
            .filter_map(|fd| connect(fd.as_raw_fd(), &addr).err())
            .collect();

        assert!(refused.is_empty(), "refused: {refused:?}");
    }
}
