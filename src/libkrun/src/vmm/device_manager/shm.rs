use std::collections::BTreeMap;
use std::sync::Arc;

use arch::ArchMemoryInfo;
use vm_memory::mmap::FromRangesError;
use vm_memory::region::GuestRegionCollectionError;
use vm_memory::{GuestAddress, GuestMemoryMmap, GuestRegionMmap};

#[allow(unused)]
#[derive(Debug)]
pub enum Error {
    #[cfg(any(feature = "gpu", feature = "vhost-user"))]
    DuplicatedGpuRegion,
    DuplicatedHotplugRegion,
    OutOfSpace,
    Mapping(FromRangesError),
}

/// Where memory the guest plugs in while it runs goes. Unlike the shared memory
/// windows, it is guest memory, which devices can reach.
#[derive(Clone)]
pub struct HotplugRegion {
    pub guest_addr: GuestAddress,
    pub size: usize,
}

pub struct ShmManager {
    #[allow(unused)]
    next_guest_addr: u64,
    #[allow(unused)]
    page_size: usize,
    fs_regions: BTreeMap<usize, Arc<GuestRegionMmap>>,
    gpu_region: Option<Arc<GuestRegionMmap>>,
    hotplug_region: Option<HotplugRegion>,
    #[cfg(feature = "vhost-user")]
    vhost_user_regions: BTreeMap<usize, Arc<GuestRegionMmap>>,
}

/// What a hotpluggable memory region's start and size are aligned to: Linux
/// adds hotplugged memory 128 MiB at a time.
const HOTPLUG_REGION_ALIGN: u64 = 128 << 20;

impl ShmManager {
    pub fn new(info: &ArchMemoryInfo) -> ShmManager {
        Self {
            next_guest_addr: info.shm_start_addr,
            page_size: info.page_size,
            fs_regions: BTreeMap::new(),
            gpu_region: None,
            hotplug_region: None,
            #[cfg(feature = "vhost-user")]
            vhost_user_regions: BTreeMap::new(),
        }
    }

    pub fn regions(&self) -> impl Iterator<Item = &Arc<GuestRegionMmap>> {
        let regions = self.fs_regions.values().chain(&self.gpu_region);
        #[cfg(feature = "vhost-user")]
        let regions = regions.chain(self.vhost_user_regions.values());
        regions
    }

    pub fn hypervisor_memory(
        &self,
        ram: &GuestMemoryMmap,
    ) -> Result<GuestMemoryMmap, GuestRegionCollectionError> {
        self.regions().try_fold(ram.clone(), |mem, region| {
            mem.insert_region(Arc::clone(region))
        })
    }

    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    pub fn fs_region(&self, index: usize) -> Option<&Arc<GuestRegionMmap>> {
        self.fs_regions.get(&index)
    }

    #[cfg(any(feature = "gpu", feature = "vhost-user"))]
    pub fn gpu_region(&self) -> Option<&Arc<GuestRegionMmap>> {
        self.gpu_region.as_ref()
    }

    #[allow(unused)]
    fn create_region(&mut self, size: usize) -> Result<Arc<GuestRegionMmap>, Error> {
        let size = size
            .checked_next_multiple_of(self.page_size)
            .ok_or(Error::OutOfSpace)?;
        let next_guest_addr = self
            .next_guest_addr
            .checked_add(size as u64)
            .ok_or(Error::OutOfSpace)?;
        let region = GuestRegionMmap::from_range(GuestAddress(self.next_guest_addr), size, None)
            .map_err(Error::Mapping)?;
        self.next_guest_addr = next_guest_addr;
        Ok(Arc::new(region))
    }

    pub fn hotplug_region(&self) -> Option<&HotplugRegion> {
        self.hotplug_region.as_ref()
    }

    /// Reserves a region for memory the guest plugs in while it runs.
    pub fn create_hotplug_region(&mut self, size: usize) -> Result<(), Error> {
        if self.hotplug_region.is_some() {
            return Err(Error::DuplicatedHotplugRegion);
        }
        let guest_addr = self
            .next_guest_addr
            .checked_next_multiple_of(HOTPLUG_REGION_ALIGN)
            .ok_or(Error::OutOfSpace)?;
        let size = size
            .checked_next_multiple_of(HOTPLUG_REGION_ALIGN as usize)
            .ok_or(Error::OutOfSpace)?;
        self.next_guest_addr = guest_addr
            .checked_add(size as u64)
            .ok_or(Error::OutOfSpace)?;
        self.hotplug_region = Some(HotplugRegion {
            guest_addr: GuestAddress(guest_addr),
            size,
        });
        Ok(())
    }

    #[cfg(any(feature = "gpu", feature = "vhost-user"))]
    pub fn create_gpu_region(&mut self, size: usize) -> Result<(), Error> {
        if self.gpu_region.is_some() {
            Err(Error::DuplicatedGpuRegion)
        } else {
            self.gpu_region = Some(self.create_region(size)?);
            Ok(())
        }
    }

    #[cfg(not(feature = "tee"))]
    pub fn create_fs_region(&mut self, index: usize, size: usize) -> Result<(), Error> {
        let region = self.create_region(size)?;
        self.fs_regions.insert(index, region);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_region_rejects_an_overflowing_guest_address() {
        let info = ArchMemoryInfo {
            shm_start_addr: u64::MAX - 0xfff,
            page_size: 0x1000,
            ..Default::default()
        };
        let mut shm = ShmManager::new(&info);

        assert!(matches!(shm.create_region(1), Err(Error::OutOfSpace)));
        assert_eq!(shm.next_guest_addr, info.shm_start_addr);
    }

    #[test]
    fn a_hotplug_region_is_aligned_and_is_the_only_one() {
        let info = ArchMemoryInfo {
            shm_start_addr: 0x1_0000_1000,
            page_size: 0x1000,
            ..Default::default()
        };
        let mut shm = ShmManager::new(&info);
        shm.create_hotplug_region(1 << 20).unwrap();

        let region = shm.hotplug_region().unwrap();
        assert_eq!(region.guest_addr, GuestAddress(0x1_0800_0000));
        assert_eq!(region.size, 128 << 20);
        assert_eq!(shm.next_guest_addr, 0x1_1000_0000);
        assert!(matches!(
            shm.create_hotplug_region(1),
            Err(Error::DuplicatedHotplugRegion)
        ));
    }
}
