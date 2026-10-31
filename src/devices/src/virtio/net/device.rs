// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.
use crate::Error as DeviceError;
#[cfg(unix)]
use crate::virtio::PauseError;
use crate::virtio::net::Result;
use crate::virtio::net::{NUM_QUEUES, QUEUE_CONFIG};
use crate::virtio::queue::Error as QueueError;
use crate::virtio::{
    ActivateError, ActivateResult, DeviceQueue, DeviceState, InterruptTransport, QueueConfig,
    TYPE_NET, VirtioDevice,
};

use super::backend::{ReadError, WriteError};
use super::worker::NetWorker;
#[cfg(unix)]
use super::worker::NetWorkerHandle;

#[cfg(windows)]
use super::unixstream::Unixstream;
use std::cmp;
use std::io::Write;
use std::mem::size_of;
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(windows)]
use std::os::windows::io::{AsSocket, OwnedSocket};
use std::path::PathBuf;
use virtio_bindings::virtio_net::VIRTIO_NET_F_MAC;
use virtio_bindings::virtio_ring::VIRTIO_RING_F_EVENT_IDX;
use vm_memory::{ByteValued, GuestMemoryError, GuestMemoryMmap};

const VIRTIO_F_VERSION_1: u32 = 32;

#[derive(Debug)]
pub enum FrontendError {
    DescriptorChainTooSmall,
    EmptyQueue,
    GuestMemory(GuestMemoryError),
    QueueError(QueueError),
    ReadOnlyDescriptor,
}

#[derive(Debug)]
pub enum RxError {
    Backend(ReadError),
    DeviceError(DeviceError),
}

#[derive(Debug)]
pub enum TxError {
    Backend(WriteError),
    DeviceError(DeviceError),
    QueueError(QueueError),
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C, packed)]
struct VirtioNetConfig {
    mac: [u8; 6],
    status: u16,
    max_virtqueue_pairs: u16,
}

// Safe because it only has data and has no implicit padding.
unsafe impl ByteValued for VirtioNetConfig {}

pub enum VirtioNetBackend {
    #[cfg(unix)]
    UnixstreamFd(OwnedFd),
    #[cfg(windows)]
    UnixstreamFd(OwnedSocket),
    UnixstreamPath(PathBuf),
    /// The fd, and whether frames carry the virtio-net header.
    #[cfg(unix)]
    UnixgramFd(OwnedFd, bool),
    /// The path, whether to send the vfkit magic, and whether frames carry the
    /// virtio-net header.
    #[cfg(unix)]
    UnixgramPath(PathBuf, bool, bool),
    #[cfg(target_os = "linux")]
    Tap(String),
}

pub struct Net {
    id: String,
    pub cfg_backend: VirtioNetBackend,

    avail_features: u64,
    acked_features: u64,

    pub(crate) device_state: DeviceState,

    config: VirtioNetConfig,

    #[cfg(windows)]
    worker_socket: Option<OwnedSocket>,
    #[cfg(windows)]
    worker: Option<NetWorker>,
    #[cfg(unix)]
    worker: Option<NetWorkerHandle>,
    /// The worker that a reset or a pause stopped, which the next activation or the resume runs
    /// again.
    #[cfg(unix)]
    stopped_worker: Option<Box<NetWorker>>,
}

impl Net {
    /// Create a new virtio network device using the backend
    pub fn new(
        id: String,
        cfg_backend: VirtioNetBackend,
        mac: [u8; 6],
        features: u32,
    ) -> Result<Self> {
        let avail_features = features as u64
            | (1 << VIRTIO_NET_F_MAC)
            | (1 << VIRTIO_RING_F_EVENT_IDX)
            | (1 << VIRTIO_F_VERSION_1);

        let config = VirtioNetConfig {
            mac,
            status: 0,
            max_virtqueue_pairs: 0,
        };

        Ok(Net {
            id,
            cfg_backend,

            avail_features,
            acked_features: 0u64,

            device_state: DeviceState::Inactive,
            config,
            #[cfg(windows)]
            worker_socket: None,
            worker: None,
            #[cfg(unix)]
            stopped_worker: None,
        })
    }

    /// Provides the ID of this net device.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Provides the virtio-net backend of this net device.
    pub fn backend(&self) -> &VirtioNetBackend {
        &self.cfg_backend
    }
}

impl VirtioDevice for Net {
    fn avail_features(&self) -> u64 {
        self.avail_features
    }

    fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features;
    }

    fn device_type(&self) -> u32 {
        TYPE_NET
    }

    fn device_name(&self) -> &str {
        "net"
    }

    fn queue_config(&self) -> &[QueueConfig] {
        &QUEUE_CONFIG
    }

    fn config_len(&self) -> Option<u32> {
        Some(size_of::<VirtioNetConfig>() as u32)
    }

    fn read_config(&self, offset: u64, mut data: &mut [u8]) {
        let config_slice = self.config.as_slice();
        let config_len = config_slice.len() as u64;
        if offset >= config_len {
            error!("Failed to read config space");
            return;
        }
        if let Some(end) = offset.checked_add(data.len() as u64) {
            // This write can't fail, offset and end are checked against config_len.
            data.write_all(&config_slice[offset as usize..cmp::min(end, config_len) as usize])
                .unwrap();
        }
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        log::warn!(
            "Net: guest driver attempted to write device config (offset={:x}, len={:x})",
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
        let [rx_q, tx_q]: [_; NUM_QUEUES] = queues.try_into().map_err(|_| {
            error!("Cannot perform activate. Expected {} queue(s)", NUM_QUEUES);
            ActivateError::BadActivate
        })?;

        #[cfg(windows)]
        {
            if self.worker.is_some() {
                error!("virtio-net worker already exists");
                return Err(ActivateError::BadActivate);
            }

            let worker_socket = match &self.cfg_backend {
                VirtioNetBackend::UnixstreamFd(fd) => fd.as_socket(),
                VirtioNetBackend::UnixstreamPath(path) => {
                    if self.worker_socket.is_none() {
                        let stream = Unixstream::open(path.clone())
                            .map_err(|_| ActivateError::BadActivate)?;
                        self.worker_socket = Some(stream.fd);
                    }
                    self.worker_socket
                        .as_ref()
                        .expect("worker_socket is initialized")
                        .as_socket()
                }
            };

            let worker = NetWorker::start(
                rx_q,
                tx_q,
                interrupt.clone(),
                mem.clone(),
                self.acked_features,
                worker_socket,
            )?;
            self.worker = Some(worker);
            self.device_state = DeviceState::Activated(mem, interrupt);
            Ok(())
        }

        #[cfg(not(windows))]
        {
            let worker = match self.stopped_worker.take() {
                Some(mut worker) => worker
                    .set_queues(
                        rx_q,
                        tx_q,
                        interrupt.clone(),
                        mem.clone(),
                        self.acked_features,
                    )
                    .map(|()| worker),
                None => NetWorker::new(
                    rx_q,
                    tx_q,
                    interrupt.clone(),
                    mem.clone(),
                    self.acked_features,
                    &self.cfg_backend,
                )
                .map(Box::new),
            };
            match worker {
                Ok(worker) => {
                    self.worker = Some(worker.run());
                    self.device_state = DeviceState::Activated(mem, interrupt);
                    Ok(())
                }
                Err(err) => {
                    error!(
                        "Error activating virtio-net ({}) backend: {err:?}",
                        self.id()
                    );
                    Err(ActivateError::BadActivate)
                }
            }
        }
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    #[cfg(unix)]
    fn pause(&mut self) -> std::result::Result<Vec<DeviceQueue>, PauseError> {
        let worker = self
            .worker
            .take()
            .ok_or_else(|| PauseError::Failed("virtio-net has no worker".into()))?
            .stop()
            .map_err(|_| PauseError::Failed("the virtio-net worker panicked".into()))?;
        let queues = worker.queues();
        self.stopped_worker = Some(worker);
        Ok(queues)
    }

    /// Runs a paused worker again, or connects a new one on a device restored from a snapshot.
    #[cfg(unix)]
    fn resume(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: InterruptTransport,
        queues: Vec<DeviceQueue>,
    ) -> ActivateResult {
        match self.stopped_worker.take() {
            Some(worker) => {
                self.worker = Some(worker.run());
                Ok(())
            }
            None => self.activate(mem, interrupt, queues),
        }
    }

    fn reset(&mut self) -> bool {
        #[cfg(windows)]
        {
            if let Some(worker) = self.worker.take() {
                worker.stop();
            }
        }
        #[cfg(not(windows))]
        {
            if let Some(worker) = self.worker.take() {
                match worker.stop() {
                    Ok(worker) => self.stopped_worker = Some(worker),
                    Err(_) => {
                        error!("virtio-net ({}) worker panicked", self.id());
                        return false;
                    }
                }
            }
        }
        self.acked_features = 0;
        self.device_state = DeviceState::Inactive;
        true
    }
}

#[cfg(all(test, unix))]
mod tests {
    #[cfg(target_os = "linux")]
    use std::io::Read;
    use std::os::unix::net::UnixDatagram;
    #[cfg(target_os = "linux")]
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    #[cfg(target_os = "linux")]
    use std::thread;
    use std::time::Duration;

    use utils::eventfd::{EFD_NONBLOCK, EventFd};
    use vm_memory::{Bytes, GuestAddress};

    use super::*;
    use crate::virtio::Queue;
    use crate::virtio::device::{InterruptHandler, InterruptType};
    use crate::virtio::net::VNET_HDR_LEN;
    use crate::virtio::queue::tests::VirtQueue as TestQueue;

    const TIMEOUT: Duration = Duration::from_secs(5);
    const FRAME: GuestAddress = GuestAddress(0x10000);

    struct NoopInterrupt;

    impl InterruptHandler for NoopInterrupt {
        fn try_signal(&self, _interrupt: InterruptType) -> std::result::Result<(), DeviceError> {
            Ok(())
        }
    }

    fn net(backend: VirtioNetBackend) -> Net {
        Net::new("net0".into(), backend, [2, 0, 0, 0, 0, 1], 0).unwrap()
    }

    /// Activates the device as a driver that sends one frame.
    fn activate_and_send(net: &mut Net, mem: &GuestMemoryMmap, ring: &TestQueue, payload: &[u8]) {
        let len = VNET_HDR_LEN + payload.len();
        mem.write_slice(payload, GuestAddress(FRAME.0 + VNET_HDR_LEN as u64))
            .unwrap();
        ring.dtable[0].set(FRAME.0, len as u32, 0, 0);
        ring.avail.ring[0].set(0);
        ring.avail.idx.set(1);
        let events = [(); 2].map(|()| Arc::new(EventFd::new(EFD_NONBLOCK).unwrap()));
        let queues = vec![
            DeviceQueue::new(Queue::new(8), events[0].clone()),
            DeviceQueue::new(ring.create_queue(), events[1].clone()),
        ];
        let interrupt = InterruptTransport::from_handler(Arc::new(NoopInterrupt));
        net.activate(mem.clone(), interrupt, queues).unwrap();
        events[1].write(1).unwrap();
    }

    #[test]
    fn a_reset_device_sends_on_the_same_connection_when_activated_again() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x30000)]).unwrap();
        let (socket, peer) = UnixDatagram::pair().unwrap();
        peer.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut net = net(VirtioNetBackend::UnixgramFd(socket.into(), false));
        let mut received = [0; 128];

        for (activation, start) in [0, 0x1000].into_iter().enumerate() {
            let ring = TestQueue::new(GuestAddress(start), &mem, 8);
            let payload = [activation as u8 + 1; 64];
            activate_and_send(&mut net, &mem, &ring, &payload);
            let len = peer.recv(&mut received).unwrap();
            assert_eq!(received[..len], payload);

            assert!(net.reset());
            assert!(!net.is_activated());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_frame_that_a_reset_interrupts_is_finished_before_the_next_one() {
        use nix::sys::socket::{setsockopt, sockopt};

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x30000)]).unwrap();
        let (socket, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(TIMEOUT)).unwrap();
        let control = socket.try_clone().unwrap();
        let mut net = net(VirtioNetBackend::UnixstreamFd(socket.into()));
        let mut expected = Vec::new();

        for (activation, len) in [64, 65500, 65500].into_iter().enumerate() {
            let ring = TestQueue::new(GuestAddress(activation as u64 * 0x1000), &mem, 8);
            let payload = vec![activation as u8 + 1; len];
            expected.extend_from_slice(&(len as u32).to_be_bytes());
            expected.extend_from_slice(&payload);
            activate_and_send(&mut net, &mem, &ring, &payload);
            if activation < 2 {
                while ring.used.idx.get() == 0 {
                    thread::yield_now();
                }
                assert!(net.reset());
                // Connecting enlarged the buffer. Leave no room for a whole frame.
                setsockopt(&control, sockopt::SndBuf, &4096).unwrap();
            }
        }

        let mut received = vec![0; expected.len()];
        peer.read_exact(&mut received).unwrap();
        assert!(received == expected);
    }
}
