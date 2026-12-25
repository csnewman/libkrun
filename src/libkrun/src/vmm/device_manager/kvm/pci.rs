// Copyright 2026 The libkrun Authors.
// SPDX-License-Identifier: Apache-2.0

//! PCI root and virtio-pci registration for the KVM backend: on x86_64,
//! described to the guest by ACPI; on aarch64, by the device tree, a generic
//! ECAM host bridge.

use std::fmt::{Display, Formatter};
use std::io;
use std::sync::{Arc, Mutex};

#[cfg(target_arch = "x86_64")]
use devices::pci::ConfigMechanism1;
use devices::pci::{
    BarWindow, Ecam, PciAddress, PciFunction, PciIntxLine, PciMsiSender, PciQueueNotifications,
    PciRootError,
};
use devices::virtio::{
    CreatePciTransportError, VIRTIO_PCI_BAR0_SIZE, VirtioDevice, VirtioPciTransport,
};
use devices::{Bus, Snapshottable};
use kvm_bindings::kvm_msi;
use kvm_ioctls::{IoEventAddress, NoDatamatch, VmFd};
use utils::eventfd::EventFd;
use vm_memory::GuestMemoryMmap;

use crate::vmm::device_manager::irq::IrqAllocator;

const PCI_BUS0: u8 = 0;

#[derive(Debug)]
pub enum Error {
    Bus(devices::BusError),
    CreateTransport(CreatePciTransportError),
    IrqsExhausted,
    PciRoot(PciRootError),
    #[cfg(target_arch = "aarch64")]
    CreateIts(kvm_ioctls::Error),
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bus(err) => write!(f, "failed to register PCI bus device: {err}"),
            Self::CreateTransport(err) => write!(f, "failed to create virtio-pci transport: {err}"),
            Self::IrqsExhausted => write!(f, "no more GSIs are available for PCI INTx"),
            Self::PciRoot(err) => write!(f, "failed to register PCI function: {err}"),
            #[cfg(target_arch = "aarch64")]
            Self::CreateIts(err) => write!(f, "failed to create the GIC ITS: {err}"),
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

/// A function as the guest is told of it: by ACPI on x86_64, by the device
/// tree on aarch64.
#[cfg(target_arch = "x86_64")]
pub use arch::x86_64::PciFunctionInfo;
#[cfg(target_arch = "aarch64")]
pub use devices::fdt::PciFdtFunction as PciFunctionInfo;

#[cfg(target_arch = "aarch64")]
use arch::aarch64::layout::{
    GIC_ITS_SIZE, GIC_ITS_START, PCI_BAR_END, PCI_BAR_START, PCI_ECAM_SIZE, PCI_ECAM_START,
};
#[cfg(target_arch = "x86_64")]
use arch::x86_64::layout::{PCI_BAR_END, PCI_BAR_START, PCI_ECAM_SIZE, PCI_ECAM_START};
#[cfg(target_arch = "aarch64")]
use devices::fdt::PciFdtInfo;

/// Owns the bus-0 PCI functions and their guest address windows.
pub struct PciHostManager {
    root: devices::pci::SharedPciRoot,
    next_device: u8,
    irqs: IrqAllocator,
    functions: Vec<PciFunctionInfo>,
    /// The GIC ITS, through which functions added after it send MSIs.
    #[cfg(target_arch = "aarch64")]
    its: Option<kvm_ioctls::DeviceFd>,
    snapshottables: Vec<(String, Arc<Mutex<dyn Snapshottable>>)>,
}

struct KvmPciIntxLine {
    vm: Arc<VmFd>,
    gsi: u32,
}

impl PciIntxLine for KvmPciIntxLine {
    fn set_level(&self, asserted: bool) -> std::io::Result<()> {
        // On aarch64 the line is named by its type and GIC interrupt ID: an
        // SPI, numbered from 32.
        #[cfg(target_arch = "aarch64")]
        let line = (kvm_bindings::KVM_ARM_IRQ_TYPE_SPI << kvm_bindings::KVM_ARM_IRQ_TYPE_SHIFT)
            | (self.gsi + 32);
        #[cfg(target_arch = "x86_64")]
        let line = self.gsi;
        self.vm
            .set_irq_line(line, asserted)
            .map_err(|err| std::io::Error::from_raw_os_error(err.errno()))
    }
}

/// Delivers a function's MSI-X messages with KVM_SIGNAL_MSI, so the guest
/// takes each interrupt without reading the ISR.
struct KvmPciMsiSender {
    vm: Arc<VmFd>,
    /// The function's device ID for a GIC ITS, which tells functions apart
    /// by it: its requester ID.
    devid: Option<u32>,
}

impl PciMsiSender for KvmPciMsiSender {
    fn send(&self, address: u64, data: u32) -> io::Result<()> {
        let msi = kvm_msi {
            address_lo: address as u32,
            address_hi: (address >> u32::BITS) as u32,
            data,
            flags: if self.devid.is_some() {
                kvm_bindings::KVM_MSI_VALID_DEVID
            } else {
                0
            },
            devid: self.devid.unwrap_or(0),
            ..Default::default()
        };
        // Zero is a message the guest blocked, which it asked for.
        self.vm
            .signal_msi(msi)
            .map(|_| ())
            .map_err(|err| io::Error::from_raw_os_error(err.errno()))
    }
}

/// Registers a function's queue notify addresses as KVM ioeventfds.
struct KvmQueueNotifications {
    vm: Arc<VmFd>,
    events: Vec<(u64, Arc<EventFd>)>,
}

impl PciQueueNotifications for KvmQueueNotifications {
    fn relocate(&self, from: Option<u64>, to: Option<u64>) -> io::Result<()> {
        let errno = |err: kvm_ioctls::Error| io::Error::from_raw_os_error(err.errno());
        if let Some(base) = from {
            for (offset, event) in &self.events {
                self.vm
                    .unregister_ioevent(event, &IoEventAddress::Mmio(base + offset), NoDatamatch)
                    .map_err(errno)?;
            }
        }
        if let Some(base) = to {
            for (offset, event) in &self.events {
                self.vm
                    .register_ioevent(event, &IoEventAddress::Mmio(base + offset), NoDatamatch)
                    .map_err(errno)?;
            }
        }
        Ok(())
    }
}

impl PciHostManager {
    pub fn new(irqs: IrqAllocator) -> Self {
        Self {
            root: devices::pci::PciRoot::shared(),
            next_device: 1,
            irqs,
            functions: Vec::new(),
            #[cfg(target_arch = "aarch64")]
            its: None,
            snapshottables: Vec::new(),
        }
    }

    /// The functions' transports, for a snapshot, in registration order.
    pub fn snapshottables(&self) -> &[(String, Arc<Mutex<dyn Snapshottable>>)] {
        &self.snapshottables
    }

    /// The ITS's state for a snapshot, with the vCPUs paused. Its tables go
    /// into guest memory, which the snapshot's memory image carries.
    #[cfg(target_arch = "aarch64")]
    pub fn save_its(&self) -> std::result::Result<Option<Vec<u8>>, String> {
        let Some(its) = &self.its else {
            return Ok(None);
        };
        its_ctrl(its, kvm_bindings::KVM_DEV_ARM_ITS_SAVE_TABLES)
            .map_err(|e| format!("saving the ITS tables: {e}"))?;
        let mut regs = Vec::with_capacity(ITS_REGS.len());
        for &offset in ITS_REGS {
            let value =
                its_get(its, offset).map_err(|e| format!("ITS register {offset:#x}: {e}"))?;
            regs.push((offset, value));
        }
        bincode::encode_to_vec(&regs, bincode::config::standard())
            .map(Some)
            .map_err(|e| e.to_string())
    }

    /// Loads what [`PciHostManager::save_its`] saved, once the redistributors
    /// and guest memory are restored.
    #[cfg(target_arch = "aarch64")]
    pub fn restore_its(&self, state: &[u8]) -> std::result::Result<(), String> {
        let Some(its) = &self.its else {
            return Err("the snapshot has an ITS, this VM doesn't".into());
        };
        let (regs, _): (Vec<(u32, u64)>, _) =
            bincode::decode_from_slice(state, bincode::config::standard())
                .map_err(|e| format!("ITS state: {e}"))?;
        let value = |offset: u32| {
            regs.iter()
                .find(|(o, _)| *o == offset)
                .map(|(_, v)| *v)
                .ok_or_else(|| format!("ITS state lacks register {offset:#x}"))
        };
        let set = |offset: u32| -> std::result::Result<(), String> {
            its_set(its, offset, value(offset)?)
                .map_err(|e| format!("ITS register {offset:#x}: {e}"))
        };
        // The order KVM documents: GITS_IIDR before any other register, the
        // tables restored from guest memory, and GITS_CTLR last.
        set(GITS_IIDR)?;
        set(GITS_CBASER)?;
        for n in 0..8 {
            set(GITS_BASER + 8 * n)?;
        }
        set(GITS_CREADR)?;
        set(GITS_CWRITER)?;
        its_ctrl(its, kvm_bindings::KVM_DEV_ARM_ITS_RESTORE_TABLES)
            .map_err(|e| format!("restoring the ITS tables: {e}"))?;
        set(GITS_CTLR)
    }

    /// Creates the GIC ITS, through which the functions added after it
    /// send their MSIs. The GIC must be a GICv3, created before.
    #[cfg(target_arch = "aarch64")]
    pub fn enable_its(&mut self, vm: &VmFd) -> Result<()> {
        let mut device = kvm_bindings::kvm_create_device {
            type_: kvm_bindings::kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_ITS,
            fd: 0,
            flags: 0,
        };
        let its = vm.create_device(&mut device).map_err(Error::CreateIts)?;
        let addr = GIC_ITS_START;
        its.set_device_attr(&kvm_bindings::kvm_device_attr {
            group: kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ADDR,
            attr: u64::from(kvm_bindings::KVM_VGIC_ITS_ADDR_TYPE),
            addr: &addr as *const u64 as u64,
            flags: 0,
        })
        .map_err(Error::CreateIts)?;
        its.set_device_attr(&kvm_bindings::kvm_device_attr {
            group: kvm_bindings::KVM_DEV_ARM_VGIC_GRP_CTRL,
            attr: u64::from(kvm_bindings::KVM_DEV_ARM_VGIC_CTRL_INIT),
            addr: 0,
            flags: 0,
        })
        .map_err(Error::CreateIts)?;
        self.its = Some(its);
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    pub fn register_config_io(&self, bus: &mut Bus) -> Result<()> {
        bus.insert(
            Arc::new(Mutex::new(ConfigMechanism1::new(self.root.clone()))),
            devices::pci::CONFIG_MECHANISM_1_ADDRESS,
            devices::pci::CONFIG_MECHANISM_1_SIZE,
        )
        .map_err(Error::Bus)
    }

    pub fn register_mmio(&self, bus: &mut Bus) -> Result<()> {
        bus.insert(
            Arc::new(Mutex::new(Ecam::new(self.root.clone()))),
            PCI_ECAM_START,
            PCI_ECAM_SIZE,
        )
        .map_err(Error::Bus)?;
        bus.insert(
            Arc::new(Mutex::new(BarWindow::new(self.root.clone(), PCI_BAR_START))),
            PCI_BAR_START,
            PCI_BAR_END - PCI_BAR_START,
        )
        .map_err(Error::Bus)
    }

    pub fn register_virtio_device(
        &mut self,
        vm: Arc<VmFd>,
        guest_memory: GuestMemoryMmap,
        device: Arc<Mutex<dyn VirtioDevice>>,
    ) -> Result<PciFunctionInfo> {
        if self.next_device > 31 {
            return Err(Error::IrqsExhausted);
        }

        let address = PciAddress::new(PCI_BUS0, self.next_device, 0);
        let bar_base = PCI_BAR_START + u64::from(self.next_device - 1) * VIRTIO_PCI_BAR0_SIZE;
        if bar_base + VIRTIO_PCI_BAR0_SIZE > PCI_BAR_END {
            return Err(Error::IrqsExhausted);
        }
        let irq = self.irqs.alloc().map_err(|_| Error::IrqsExhausted)?;
        let intx_line = Arc::new(KvmPciIntxLine {
            vm: vm.clone(),
            gsi: irq,
        });
        #[cfg(target_arch = "x86_64")]
        let msi_sender: Option<Arc<dyn PciMsiSender>> = Some(Arc::new(KvmPciMsiSender {
            vm: vm.clone(),
            devid: None,
        }));
        // An MSI on aarch64 needs a GIC ITS to turn it into an interrupt.
        #[cfg(target_arch = "aarch64")]
        let msi_sender = self.its.as_ref().map(|_| {
            let sender: Arc<dyn PciMsiSender> = Arc::new(KvmPciMsiSender {
                vm: vm.clone(),
                devid: Some(u32::from(address.device) << 3 | u32::from(address.function)),
            });
            sender
        });
        let mut transport = VirtioPciTransport::new(
            guest_memory,
            device,
            irq as u8,
            intx_line,
            msi_sender,
            bar_base as u32,
        )
        .map_err(Error::CreateTransport)?;
        let events = transport.queue_notify_events();
        transport.set_queue_notifications(Arc::new(KvmQueueNotifications { vm, events }));

        // Named apart from the MMIO devices, which may be of the same kind.
        let id = super::super::snapshot_id(
            &self.snapshottables,
            &format!("pci.{}", transport.device().lock().unwrap().device_name()),
        );
        let transport = Arc::new(Mutex::new(transport));
        let function: Arc<Mutex<dyn PciFunction>> = transport.clone();
        self.root
            .lock()
            .expect("Poisoned PCI root lock")
            .insert(address, function)
            .map_err(Error::PciRoot)?;
        self.snapshottables.push((id, transport));

        #[cfg(target_arch = "x86_64")]
        let info = PciFunctionInfo {
            device: address.device,
            function: address.function,
            gsi: irq,
        };
        #[cfg(target_arch = "aarch64")]
        let info = PciFunctionInfo {
            device: address.device,
            irq,
        };
        self.functions.push(info);
        self.next_device += 1;
        Ok(info)
    }

    #[cfg(target_arch = "aarch64")]
    pub fn fdt_info(&self) -> PciFdtInfo {
        PciFdtInfo {
            ecam_base: PCI_ECAM_START,
            ecam_size: PCI_ECAM_SIZE,
            bar_base: PCI_BAR_START,
            bar_size: PCI_BAR_END - PCI_BAR_START,
            functions: self.functions.clone(),
            its: self.its.as_ref().map(|_| (GIC_ITS_START, GIC_ITS_SIZE)),
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub fn acpi_info(&self) -> arch::x86_64::PciHostInfo {
        arch::x86_64::PciHostInfo {
            ecam_base: arch::x86_64::layout::PCI_ECAM_START,
            bar_start: arch::x86_64::layout::PCI_BAR_START,
            bar_size: arch::x86_64::layout::PCI_BAR_END - arch::x86_64::layout::PCI_BAR_START,
            functions: self.functions.clone(),
        }
    }
}

#[cfg(target_arch = "aarch64")]
const GITS_CTLR: u32 = 0x0000;
#[cfg(target_arch = "aarch64")]
const GITS_IIDR: u32 = 0x0004;
#[cfg(target_arch = "aarch64")]
const GITS_CBASER: u32 = 0x0080;
#[cfg(target_arch = "aarch64")]
const GITS_CWRITER: u32 = 0x0088;
#[cfg(target_arch = "aarch64")]
const GITS_CREADR: u32 = 0x0090;
#[cfg(target_arch = "aarch64")]
const GITS_BASER: u32 = 0x0100;

#[cfg(target_arch = "aarch64")]
const ITS_REGS: &[u32] = &[
    GITS_CTLR,
    GITS_IIDR,
    GITS_CBASER,
    GITS_CWRITER,
    GITS_CREADR,
    GITS_BASER,
    GITS_BASER + 0x08,
    GITS_BASER + 0x10,
    GITS_BASER + 0x18,
    GITS_BASER + 0x20,
    GITS_BASER + 0x28,
    GITS_BASER + 0x30,
    GITS_BASER + 0x38,
];

#[cfg(target_arch = "aarch64")]
fn its_get(its: &kvm_ioctls::DeviceFd, offset: u32) -> std::result::Result<u64, kvm_ioctls::Error> {
    let mut value = 0u64;
    let mut attr = kvm_bindings::kvm_device_attr {
        group: kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
        attr: u64::from(offset),
        addr: &mut value as *mut u64 as u64,
        flags: 0,
    };
    // SAFETY: `addr` points at a u64 that outlives the call, which is what
    // this group writes.
    unsafe { its.get_device_attr(&mut attr) }?;
    Ok(value)
}

#[cfg(target_arch = "aarch64")]
fn its_set(
    its: &kvm_ioctls::DeviceFd,
    offset: u32,
    value: u64,
) -> std::result::Result<(), kvm_ioctls::Error> {
    its.set_device_attr(&kvm_bindings::kvm_device_attr {
        group: kvm_bindings::KVM_DEV_ARM_VGIC_GRP_ITS_REGS,
        attr: u64::from(offset),
        addr: &value as *const u64 as u64,
        flags: 0,
    })
}

#[cfg(target_arch = "aarch64")]
fn its_ctrl(its: &kvm_ioctls::DeviceFd, attr: u32) -> std::result::Result<(), kvm_ioctls::Error> {
    its.set_device_attr(&kvm_bindings::kvm_device_attr {
        group: kvm_bindings::KVM_DEV_ARM_VGIC_GRP_CTRL,
        attr: u64::from(attr),
        addr: 0,
        flags: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::super::super::super::builder;
    use super::*;
    #[cfg(target_arch = "x86_64")]
    use crate::vmm::device_manager::mmio::MMIODeviceManager;
    #[cfg(target_arch = "aarch64")]
    use devices::legacy::KvmGicV3;
    #[cfg(target_arch = "x86_64")]
    use devices::legacy::{DummyIrqChip, KvmIoapic};
    #[cfg(target_arch = "x86_64")]
    use devices::virtio::MmioTransport;
    use devices::virtio::{ActivateResult, DeviceQueue, InterruptTransport, QueueConfig};
    use vm_memory::GuestAddress;

    /// VIRTIO_F_VERSION_1 feature bit, required by the PCI transport.
    const VIRTIO_F_VERSION_1: u32 = 32;
    const QUEUE_CONFIG: &[QueueConfig] = &[QueueConfig::new(64)];

    struct DummyDevice;

    impl VirtioDevice for DummyDevice {
        fn avail_features(&self) -> u64 {
            1u64 << VIRTIO_F_VERSION_1
        }

        fn acked_features(&self) -> u64 {
            0
        }

        fn set_acked_features(&mut self, _: u64) {}

        fn device_type(&self) -> u32 {
            0
        }

        fn device_name(&self) -> &str {
            "dummy"
        }

        fn queue_config(&self) -> &[QueueConfig] {
            QUEUE_CONFIG
        }

        fn config_len(&self) -> Option<u32> {
            Some(0)
        }

        fn read_config(&self, _offset: u64, _data: &mut [u8]) {}

        fn write_config(&mut self, _offset: u64, _data: &[u8]) {}

        fn activate(
            &mut self,
            _mem: GuestMemoryMmap,
            _intc: InterruptTransport,
            _queues: Vec<DeviceQueue>,
        ) -> ActivateResult {
            Ok(())
        }

        fn is_activated(&self) -> bool {
            false
        }
    }

    fn dummy_device() -> Arc<Mutex<dyn VirtioDevice>> {
        Arc::new(Mutex::new(DummyDevice))
    }

    // The MMIO device's irqfd needs an in-kernel irqchip: the IOAPIC.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_mmio_and_pci_devices_get_distinct_irqs() {
        let guest_mem = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0x0), 0x1000),
            (GuestAddress(0x1000), 0x1000),
        ])
        .unwrap();
        let mut arch_mem_info = arch::ArchMemoryInfo::default();
        let vm = builder::setup_vm(&guest_mem, &mut arch_mem_info, false).unwrap();
        let _kvmioapic = KvmIoapic::new(vm.fd()).unwrap();

        let irqs = IrqAllocator::new(arch::IRQ_BASE, arch::IRQ_MAX, arch::IRQ_RESERVED);
        let mut mmio = MMIODeviceManager::new(&mut 0xd000_0000, irqs.clone());
        let mut pci = PciHostManager::new(irqs);

        // Same order as build_microvm(): an MMIO device (the RTC) is attached
        // before the PCI devices.
        let transport = MmioTransport::new(
            guest_mem.clone(),
            DummyIrqChip::new().into(),
            dummy_device(),
        )
        .unwrap();
        let (_, mmio_irq) = mmio.register_mmio_device(vm.fd(), transport, 0).unwrap();
        let first = pci
            .register_virtio_device(vm.fd_shared(), guest_mem.clone(), dummy_device())
            .unwrap();
        let second = pci
            .register_virtio_device(vm.fd_shared(), guest_mem.clone(), dummy_device())
            .unwrap();
        // The third PCI device would land on IRQ_RTC_CMOS and is pushed past
        // it; allocation continues normally afterwards.
        let third = pci
            .register_virtio_device(vm.fd_shared(), guest_mem.clone(), dummy_device())
            .unwrap();
        let fourth = pci
            .register_virtio_device(vm.fd_shared(), guest_mem, dummy_device())
            .unwrap();

        assert_eq!(mmio_irq, arch::IRQ_BASE);
        assert_eq!(first.gsi, arch::IRQ_BASE + 1);
        assert_eq!(second.gsi, arch::IRQ_BASE + 2);
        assert_eq!(third.gsi, arch::IRQ_RTC_CMOS + 1);
        assert_eq!(fourth.gsi, arch::IRQ_RTC_CMOS + 2);
    }

    /// The capability IDs of function 0 of `device`, read through ECAM.
    fn capability_ids(bus: &Bus, device: u8) -> Vec<u8> {
        let config = |offset: u64| {
            let mut byte = [0u8];
            assert!(bus.read(
                0,
                PCI_ECAM_START + (u64::from(device) << 15) + offset,
                &mut byte
            ));
            byte[0]
        };
        let mut at = config(0x34);
        let mut ids = Vec::new();
        while at != 0 && ids.len() < 16 {
            ids.push(config(u64::from(at)));
            at = config(u64::from(at) + 1);
        }
        ids
    }

    const PCI_CAP_ID_MSIX: u8 = 0x11;

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_pci_functions_offer_msix() {
        let guest_mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0x0), 0x1000)]).unwrap();
        let mut arch_mem_info = arch::ArchMemoryInfo::default();
        let vm = builder::setup_vm(&guest_mem, &mut arch_mem_info, false).unwrap();
        let _kvmioapic = KvmIoapic::new(vm.fd()).unwrap();

        let irqs = IrqAllocator::new(arch::IRQ_BASE, arch::IRQ_MAX, arch::IRQ_RESERVED);
        let mut pci = PciHostManager::new(irqs);
        let mut bus = Bus::new();
        pci.register_mmio(&mut bus).unwrap();
        let info = pci
            .register_virtio_device(vm.fd_shared(), guest_mem, dummy_device())
            .unwrap();

        let ids = capability_ids(&bus, info.device);
        assert!(
            ids.contains(&PCI_CAP_ID_MSIX),
            "capabilities {ids:x?} have no MSI-X"
        );
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn test_pci_functions_offer_msix_only_with_an_its() {
        let guest_mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0x0), 0x1000)]).unwrap();
        let mut arch_mem_info = arch::ArchMemoryInfo::default();
        let vm = builder::setup_vm(&guest_mem, &mut arch_mem_info, false).unwrap();
        let _gic = KvmGicV3::new(vm.fd(), 1).unwrap();

        let irqs = IrqAllocator::new(arch::IRQ_BASE, arch::IRQ_MAX, arch::IRQ_RESERVED);
        let mut pci = PciHostManager::new(irqs);
        let mut bus = Bus::new();
        pci.register_mmio(&mut bus).unwrap();

        let before = pci
            .register_virtio_device(vm.fd_shared(), guest_mem.clone(), dummy_device())
            .unwrap();
        pci.enable_its(vm.fd()).unwrap();
        let after = pci
            .register_virtio_device(vm.fd_shared(), guest_mem, dummy_device())
            .unwrap();

        let ids = capability_ids(&bus, before.device);
        assert!(
            !ids.contains(&PCI_CAP_ID_MSIX),
            "MSI-X {ids:x?} with no ITS"
        );
        let ids = capability_ids(&bus, after.device);
        assert!(
            ids.contains(&PCI_CAP_ID_MSIX),
            "capabilities {ids:x?} have no MSI-X"
        );
        assert_eq!(pci.fdt_info().its, Some((GIC_ITS_START, GIC_ITS_SIZE)));
    }

    #[test]
    fn test_pci_reports_exhausted_shared_irqs() {
        let guest_mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0x0), 0x1000)]).unwrap();
        let mut arch_mem_info = arch::ArchMemoryInfo::default();
        let vm = builder::setup_vm(&guest_mem, &mut arch_mem_info, false).unwrap();

        let irqs = IrqAllocator::new(arch::IRQ_BASE, arch::IRQ_BASE, &[]);
        // Another manager already took the only IRQ.
        irqs.alloc().unwrap();
        let mut pci = PciHostManager::new(irqs);

        let err = pci
            .register_virtio_device(vm.fd_shared(), guest_mem, dummy_device())
            .unwrap_err();
        assert!(matches!(err, Error::IrqsExhausted));
    }
}
