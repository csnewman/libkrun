// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use utils::byte_order;
use utils::eventfd::EventFd;
use vm_memory::{Bytes, GuestMemoryMmap};

use super::super::{
    ActivateError, ActivateResult, DeviceQueue, DeviceState, PauseError, Queue as VirtQueue,
    QueueConfig, VirtioDevice,
};
use super::TsiFlags;
use super::muxer::VsockMuxer;
use super::packet::VsockPacket;
use super::{defs, defs::uapi};
use crate::virtio::InterruptTransport;

pub(crate) const RXQ_INDEX: usize = 0;
pub(crate) const TXQ_INDEX: usize = 1;
pub(crate) const EVQ_INDEX: usize = 2;

/// The virtio features supported by our vsock device:
/// - VIRTIO_F_VERSION_1: the device conforms to at least version 1.0 of the VirtIO spec.
/// - VIRTIO_F_IN_ORDER: the device returns used buffers in the same order that the driver makes
///   them available.
pub(crate) const AVAIL_FEATURES: u64 = (1 << uapi::VIRTIO_F_VERSION_1 as u64)
    | (1 << uapi::VIRTIO_F_IN_ORDER as u64)
    | (1 << uapi::VIRTIO_VSOCK_F_DGRAM);

pub struct Vsock {
    cid: u64,
    pub(crate) muxer: VsockMuxer,
    pub(crate) queue_rx: Option<Arc<Mutex<VirtQueue>>>,
    pub(crate) queue_tx: Option<Arc<Mutex<VirtQueue>>>,
    queue_ev: Option<VirtQueue>,
    // Open (true) unless the device is paused for a snapshot: the muxer's
    // threads and the proxies reach the queues themselves.
    gate: Arc<AtomicBool>,
    // How many event buffers the guest has available once it has handled a
    // transport reset, until which the RX and TX queues stay closed.
    buffers_after_reset: Option<u16>,
    // Queue events are stored separately for event handling.
    pub(crate) queue_events: Vec<Arc<EventFd>>,
    pub(crate) avail_features: u64,
    pub(crate) acked_features: u64,
    pub(crate) activate_evt: EventFd,
    pub(crate) device_state: DeviceState,
}

impl Vsock {
    /// Create a new virtio-vsock device with the given VM CID.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cid: u64,
        host_port_map: Option<HashMap<u16, u16>>,
        unix_ipc_port_map: Option<HashMap<u32, (PathBuf, bool)>>,
        tsi_flags: TsiFlags,
        proxy_limit: Option<usize>,
        send_queue_budget: Option<usize>,
    ) -> super::Result<Vsock> {
        Ok(Vsock {
            cid,
            muxer: VsockMuxer::new(
                cid,
                host_port_map,
                unix_ipc_port_map,
                tsi_flags,
                proxy_limit,
                send_queue_budget,
            )?,
            queue_rx: None,
            queue_tx: None,
            queue_ev: None,
            gate: Arc::new(AtomicBool::new(true)),
            buffers_after_reset: None,
            queue_events: Vec::new(),
            avail_features: AVAIL_FEATURES,
            acked_features: 0,
            activate_evt: EventFd::new(utils::eventfd::EFD_NONBLOCK)
                .map_err(super::VsockError::EventFd)?,
            device_state: DeviceState::Inactive,
        })
    }

    pub fn id(&self) -> &str {
        defs::VSOCK_DEV_ID
    }

    pub fn cid(&self) -> u64 {
        self.cid
    }

    /// Opens the RX and TX queues, unless the guest has yet to handle a
    /// transport reset.
    pub(crate) fn open_queues(&mut self) {
        let DeviceState::Activated(mem, _) = &self.device_state else {
            return;
        };
        if let (Some(buffers), Some(ev)) = (self.buffers_after_reset, &self.queue_ev)
            && ev.len(mem) < buffers
        {
            return;
        }
        self.buffers_after_reset = None;
        self.gate.store(true, Ordering::Release);
        for index in [RXQ_INDEX, TXQ_INDEX] {
            let _ = self.queue_events[index].write(1);
        }
    }

    /// Tells the guest that the transport was reset, and returns whether it
    /// has a buffer for that.
    fn send_transport_reset(
        &mut self,
        mem: &GuestMemoryMmap,
        interrupt: &InterruptTransport,
    ) -> bool {
        let Some(ev) = self.queue_ev.as_mut() else {
            return false;
        };
        let head = match ev.pop(mem) {
            Some(head) if head.is_write_only() => head,
            _ => return false,
        };
        let reset = uapi::VIRTIO_VSOCK_EVENT_TRANSPORT_RESET.to_le_bytes();
        if let Err(e) = mem.write_slice(&reset, head.addr) {
            error!("vsock: failed to write the transport reset event: {e:?}");
        }
        if let Err(e) = ev.add_used(mem, head.index, reset.len() as u32) {
            error!("vsock: failed to queue the transport reset event: {e:?}");
        }
        self.buffers_after_reset = Some(ev.len(mem) + 1);
        interrupt.signal_used_queue();
        true
    }

    /// Walk the driver-provided RX queue buffers and attempt to fill them up with any data that we
    /// have pending. Return `true` if descriptors have been added to the used ring, and `false`
    /// otherwise.
    pub fn process_stream_rx(&mut self) -> bool {
        debug!("process_stream_rx()");
        let mem = match self.device_state {
            DeviceState::Activated(ref mem, _) => mem,
            // This should never happen, it's been already validated in the event handler.
            DeviceState::Inactive => unreachable!(),
        };

        let mut have_used = false;

        debug!("process_rx before while");
        let queue_rx = self
            .queue_rx
            .as_ref()
            .expect("queue_rx should exist when activated");
        let mut queue_rx = queue_rx.lock().unwrap();
        while let Some(head) = queue_rx.pop(mem) {
            debug!("process_rx inside while");
            let used_len = match VsockPacket::from_rx_virtq_head(&head) {
                Ok(mut pkt) => {
                    if self.muxer.recv_pkt(&mut pkt).is_ok() {
                        pkt.finish_rx().unwrap_or(0)
                    } else {
                        // We are using a consuming iterator over the virtio buffers, so, if we can't
                        // fill in this buffer, we'll need to undo the last iterator step.
                        queue_rx.undo_pop();
                        break;
                    }
                }
                Err(e) => {
                    warn!("RX queue error: {e:?}");
                    0
                }
            };

            debug!("process_rx: something to queue");
            have_used = true;
            if let Err(e) = queue_rx.add_used(mem, head.index, used_len) {
                error!("failed to add used elements to the queue: {e:?}");
            }
        }

        have_used
    }

    /// Walk the driver-provided TX queue buffers, package them up as vsock packets, and process
    /// them. Return `true` if descriptors have been added to the used ring, and `false` otherwise.
    pub fn process_stream_tx(&mut self) -> bool {
        debug!("process_stream_tx()");
        let mem = match self.device_state {
            DeviceState::Activated(ref mem, _) => mem,
            // This should never happen, it's been already validated in the event handler.
            DeviceState::Inactive => unreachable!(),
        };

        let mut have_used = false;

        let queue_tx = self
            .queue_tx
            .as_ref()
            .expect("queue_tx should exist when activated");
        let mut queue_tx = queue_tx.lock().unwrap();
        while let Some(head) = queue_tx.pop(mem) {
            let pkt = match VsockPacket::from_tx_virtq_head(&head) {
                Ok(pkt) => pkt,
                Err(e) => {
                    error!("error reading TX packet: {e:?}");
                    have_used = true;
                    if let Err(e) = queue_tx.add_used(mem, head.index, 0) {
                        error!("failed to add used elements to the queue: {e:?}");
                    }
                    continue;
                }
            };

            if pkt.type_() == uapi::VSOCK_TYPE_DGRAM {
                debug!("process_stream_tx() is DGRAM");
                if self.muxer.send_dgram_pkt(&pkt).is_err() {
                    queue_tx.undo_pop();
                    break;
                }
            } else {
                debug!("process_stream_tx() is STREAM");
                if self.muxer.send_stream_pkt(&pkt).is_err() {
                    queue_tx.undo_pop();
                    break;
                }
            }

            have_used = true;
            if let Err(e) = queue_tx.add_used(mem, head.index, 0) {
                error!("failed to add used elements to the queue: {e:?}");
            }
        }

        have_used
    }
}

impl VirtioDevice for Vsock {
    fn avail_features(&self) -> u64 {
        self.avail_features
    }

    fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features
    }

    fn device_type(&self) -> u32 {
        uapi::VIRTIO_ID_VSOCK
    }

    fn device_name(&self) -> &str {
        "vsock"
    }

    fn queue_config(&self) -> &[QueueConfig] {
        &defs::QUEUE_CONFIG
    }

    fn config_len(&self) -> Option<u32> {
        Some(8)
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        match offset {
            0 if data.len() == 8 => byte_order::write_le_u64(data, self.cid()),
            0 if data.len() == 4 => {
                byte_order::write_le_u32(data, (self.cid() & 0xffff_ffff) as u32)
            }
            4 if data.len() == 4 => {
                byte_order::write_le_u32(data, ((self.cid() >> 32) & 0xffff_ffff) as u32)
            }
            _ => warn!(
                "virtio-vsock received invalid read request of {} bytes at offset {}",
                data.len(),
                offset
            ),
        }
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        warn!(
            "guest driver attempted to write device config (offset={:x}, len={:x})",
            offset,
            data.len()
        );
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: InterruptTransport,
        queues: Vec<DeviceQueue>,
    ) -> ActivateResult {
        if queues.len() != defs::NUM_QUEUES {
            error!(
                "Cannot perform activate. Expected {} queue(s), got {}",
                defs::NUM_QUEUES,
                queues.len()
            );
            return Err(ActivateError::BadActivate);
        }

        if self.activate_evt.write(1).is_err() {
            error!("Cannot write to activate_evt",);
            return Err(ActivateError::BadActivate);
        }

        // Store queue events for event handling.
        self.queue_events = queues.iter().map(|dq| dq.event.clone()).collect();

        // Extract queues from DeviceQueues and wrap in Arc<Mutex<>>.
        let mut queues_vec: Vec<VirtQueue> = queues.into_iter().map(|dq| dq.queue).collect();
        self.queue_ev = queues_vec.pop();
        let mut tx_queue = queues_vec.pop().unwrap();
        let mut rx_queue = queues_vec.pop().unwrap();
        tx_queue.set_snapshot_gate(self.gate.clone());
        rx_queue.set_snapshot_gate(self.gate.clone());

        self.queue_tx = Some(Arc::new(Mutex::new(tx_queue)));
        self.queue_rx = Some(Arc::new(Mutex::new(rx_queue)));
        self.muxer.activate(
            mem.clone(),
            self.queue_rx.clone().unwrap(),
            interrupt.clone(),
        );

        self.device_state = DeviceState::Activated(mem, interrupt);

        Ok(())
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn reset(&mut self) -> bool {
        if !self.muxer.reset() {
            return false;
        }
        self.queue_rx = None;
        self.queue_tx = None;
        self.queue_ev = None;
        for event in &self.queue_events {
            while event.read().is_ok() {}
        }
        while self.activate_evt.read().is_ok() {}
        self.acked_features = 0;
        self.buffers_after_reset = None;
        self.gate.store(true, Ordering::Release);
        self.device_state = DeviceState::Inactive;
        true
    }

    /// Closes the queues to the muxer's threads, which keep what they would
    /// have delivered until the device resumes.
    fn pause(&mut self) -> std::result::Result<Vec<DeviceQueue>, PauseError> {
        let (Some(rx), Some(tx), Some(ev)) = (&self.queue_rx, &self.queue_tx, &self.queue_ev)
        else {
            return Err(PauseError::Failed("vsock queues are missing".into()));
        };
        self.gate.store(false, Ordering::Release);
        // Taking each lock waits out a thread already delivering.
        let rx = rx.lock().unwrap().copy();
        let tx = tx.lock().unwrap().copy();
        Ok([rx, tx, ev.copy()]
            .into_iter()
            .zip(self.queue_events.iter().cloned())
            .map(|(queue, event)| DeviceQueue::new(queue, event))
            .collect())
    }

    /// Opens the queues again after a snapshot. On a device restored from one,
    /// whose peers' ends didn't survive, the guest is told the transport was
    /// reset, which resets its connections. It would do so to a new one too, and
    /// tell nobody, so the queues stay closed until it has.
    fn resume(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: InterruptTransport,
        queues: Vec<DeviceQueue>,
    ) -> ActivateResult {
        if self.device_state.is_activated() {
            self.open_queues();
            return Ok(());
        }
        self.gate.store(false, Ordering::Release);
        self.activate(mem.clone(), interrupt.clone(), queues)?;
        if !self.send_transport_reset(&mem, &interrupt) {
            warn!("vsock: the guest has no event buffer for the transport reset");
            self.open_queues();
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::thread;
    use std::time::{Duration, Instant};

    use utils::epoll::{EpollEvent, EventSet};
    use utils::eventfd::EFD_NONBLOCK;
    use vm_memory::{Bytes, GuestAddress};

    use super::*;
    use crate::virtio::device::{InterruptHandler, InterruptType};
    use crate::virtio::queue::VIRTQ_DESC_F_WRITE;
    use crate::virtio::queue::tests::VirtQueue as TestQueue;

    const TIMEOUT: Duration = Duration::from_secs(5);
    const GUEST_PORT: u32 = 1024;
    const PACKETS: GuestAddress = GuestAddress(0x4000);
    const PACKET_SIZE: u32 = 0x400;

    struct NoopInterrupt;

    impl InterruptHandler for NoopInterrupt {
        fn try_signal(&self, _interrupt: InterruptType) -> Result<(), crate::Error> {
            Ok(())
        }
    }

    fn wait_for<T>(what: &str, mut attempt: impl FnMut() -> Option<T>) -> T {
        let start = Instant::now();
        loop {
            if let Some(value) = attempt() {
                return value;
            }
            assert!(start.elapsed() < TIMEOUT, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Queues of a driver whose receive buffers are empty.
    fn queues(mem: &GuestMemoryMmap, rx: &TestQueue, ev: VirtQueue) -> Vec<DeviceQueue> {
        for i in 0..rx.size() {
            let addr = PACKETS.0 + u64::from(i) * u64::from(PACKET_SIZE);
            mem.write_slice(&[0; PACKET_SIZE as usize], GuestAddress(addr))
                .unwrap();
            rx.dtable[usize::from(i)].set(addr, PACKET_SIZE, VIRTQ_DESC_F_WRITE, 0);
            rx.avail.ring[usize::from(i)].set(i);
        }
        rx.avail.idx.set(rx.size());
        [rx.create_queue(), VirtQueue::new(8), ev]
            .map(|queue| DeviceQueue::new(queue, Arc::new(EventFd::new(EFD_NONBLOCK).unwrap())))
            .into()
    }

    fn interrupt() -> InterruptTransport {
        InterruptTransport::from_handler(Arc::new(NoopInterrupt))
    }

    /// Whether the guest was sent a request to connect.
    fn has_request(mem: &GuestMemoryMmap, rx: &TestQueue) -> bool {
        // On macOS the guest is sent the time as well.
        (0..rx.used.idx.get()).any(|i| {
            const OP_OFFSET: u64 = 30;
            let addr = PACKETS.0 + u64::from(i) * u64::from(PACKET_SIZE) + OP_OFFSET;
            mem.read_obj::<u16>(GuestAddress(addr)).unwrap() == uapi::VSOCK_OP_REQUEST
        })
    }

    /// Connects from the host, and returns once the guest has the request.
    fn connect(path: &Path, mem: &GuestMemoryMmap, rx: &TestQueue) -> UnixStream {
        let host = wait_for("the socket", || UnixStream::connect(path).ok());
        host.set_read_timeout(Some(TIMEOUT)).unwrap();
        wait_for("the request", || has_request(mem, rx).then_some(()));
        host
    }

    #[test]
    fn a_reset_closes_connections_and_the_next_activation_takes_new_ones() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x8000)]).unwrap();
        let path = std::env::temp_dir().join(format!("krun-reset-{}", std::process::id()));
        let ports = HashMap::from([(GUEST_PORT, (path.clone(), true))]);
        let mut vsock = Vsock::new(3, None, Some(ports), TsiFlags::empty(), None, None).unwrap();

        for start in [0, 0x1000] {
            let rx = TestQueue::new(GuestAddress(start), &mem, 8);
            vsock
                .activate(
                    mem.clone(),
                    interrupt(),
                    queues(&mem, &rx, VirtQueue::new(8)),
                )
                .unwrap();
            let mut host = connect(&path, &mem, &rx);

            assert!(vsock.reset());
            assert!(!vsock.is_activated());
            assert_eq!(host.read(&mut [0]).unwrap(), 0);
            assert!(UnixStream::connect(&path).is_err());
        }
    }

    #[test]
    fn a_restored_guest_gets_connections_once_it_handled_the_transport_reset() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x8000)]).unwrap();
        let path = std::env::temp_dir().join(format!("krun-restored-{}", std::process::id()));
        let ports = HashMap::from([(GUEST_PORT, (path.clone(), true))]);
        let mut vsock = Vsock::new(3, None, Some(ports), TsiFlags::empty(), None, None).unwrap();
        let rx = TestQueue::new(GuestAddress(0), &mem, 8);
        let ev = TestQueue::new(GuestAddress(0x1000), &mem, 8);
        for i in 0..2 {
            ev.dtable[usize::from(i)].set(0x7000 + u64::from(i) * 4, 4, VIRTQ_DESC_F_WRITE, 0);
            ev.avail.ring[usize::from(i)].set(i);
        }
        ev.avail.idx.set(2);
        vsock
            .resume(
                mem.clone(),
                interrupt(),
                queues(&mem, &rx, ev.create_queue()),
            )
            .unwrap();
        assert_eq!(ev.used.idx.get(), 1);

        let _host = wait_for("the socket", || UnixStream::connect(&path).ok());
        wait_for("the connection", || {
            vsock.muxer.has_pending_rx().then_some(())
        });
        let kicked = |vsock: &mut Vsock, index: usize| {
            let event = vsock.queue_events[index].clone();
            event.write(1).unwrap();
            EpollEvent::new(EventSet::IN, event.as_raw_fd() as u64)
        };
        // Other kicks change nothing.
        for index in [EVQ_INDEX, RXQ_INDEX] {
            let event = kicked(&mut vsock, index);
            match index {
                EVQ_INDEX => vsock.handle_evq_event(&event),
                _ => vsock.handle_rxq_event(&event),
            };
        }
        assert!(!has_request(&mem, &rx));

        ev.avail.idx.set(3);
        let event = kicked(&mut vsock, EVQ_INDEX);
        vsock.handle_evq_event(&event);
        let event = kicked(&mut vsock, RXQ_INDEX);
        vsock.handle_rxq_event(&event);
        assert!(has_request(&mem, &rx));
    }
}
