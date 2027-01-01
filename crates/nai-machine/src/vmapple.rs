//! Apple-specific MMIO and state for the vmapple-v1 machine.
use super::*;
use nai_devices::{
    Aes2Device, AesDevice, AvpRtc, AvpSealedRegs, BdifDevice, DmaConfigDoorbell, GpioDevice,
};
use nai_gpu::{APV_GFX_SIZE, APV_IOSFC_SIZE};

// vmapple / Ambrosia 0.1.3 physical address map
pub(crate) const FIRMWARE_BASE: u64 = 0x0010_0000;
pub(crate) const FIRMWARE_SIZE: u64 = 0x0010_0000;
pub(crate) const CONFIG_BLOCK_BASE: u64 = 0x0040_0000;
const CONFIG_BLOCK_SIZE: u64 = 0x0001_0000;
const DMA_DOORBELL_BASE: u64 = 0x004f_fff8;
const DMA_DOORBELL_SIZE: u64 = 0x0000_0008;
const GPIO_BASE: u64 = 0x2006_0000;
const GPIO_SIZE: u64 = 0x0000_1000;
const BDIF_BASE: u64 = 0x3000_0000;
const BDIF_SIZE: u64 = 0x0020_0000;
const APV_GFX_BASE: u64 = 0x3020_0000;
const APV_IOSFC_BASE: u64 = 0x3021_0000;

const VMAPPLE_AES0_BASE: u64 = 0x3022_0000;
const VMAPPLE_AES1_BASE: u64 = 0x3023_0000;
const VMAPPLE_AES_SIZE: u64 = 0x0000_4000;
const AVP_RTC_BASE: u64 = 0x3024_0000;
const AVP_RTC_SIZE: u64 = 0x0000_1000;
const AVP_SEALED_REGS_BASE: u64 = 0x3027_0000;
const AVP_SEALED_REGS_SIZE: u64 = 0x0000_1000;

/// Nai Ambrosia config-block extension at `CONFIG_BLOCK_BASE + 0x0f00` (`"NAIG"`).
/// When written by `nai-machine` for a Vmapple GPU, patched Ambrosia
/// preserves `/arm-io/gfx` and `/arm-io/iosurface-mapper` in the macOS DeviceTree.
pub(crate) const NAI_CFG_GPU_MAGIC_OFFSET: usize = 0x0f00;
pub(crate) const NAI_CFG_GPU_MAGIC: u32 = 0x4e41_4947;

const SPI_GPIO: u32 = 32 + 5;
const SPI_IOSFC: u32 = 32 + 0x10;
const SPI_GFX: u32 = 32 + 0x11;
const SPI_AES1: u32 = 32 + 0x12;

pub struct Vmapple {
    apple: AppleDevices,
    gpu: Option<Arc<ParavirtGpuSubsystem>>,
}
impl Machine for Vmapple {
    const KIND: nai_protocol::MachineType = nai_protocol::MachineType::VmappleV1;
    const LAYOUT: MemoryLayout = MemoryLayout {
        gic_dist: 0x1000_0000,
        gic_redist: 0x1001_0000,
        msi: 0x1fff_0000,
        msi_size: 0x0001_0000,
        uart: 0x2001_0000,
        uart_size: 0x0001_0000,
        rtc: 0x2005_0000,
        rtc_size: 0x0000_1000,
        pvpanic: 0x2007_0000,
        pvpanic_size: 0x0000_0002,
        ecam: 0x4000_0000,
        ecam_size: 0x1000_0000,
        pci_mmio: 0x5000_0000,
        ram_base: 0x1_0000_0000,
        pci_mmio_size: 0xb000_0000,
        dax: 0x0c_0000_0000,
        uart_intid: 33,
        pci_intid: 64,
        msi_spi_offset: 48,
        msi_count: 128,
    };
    const RESET_PC: u64 = FIRMWARE_BASE;
    const REGIONS: &'static [(u64, u64, bool)] = &[
        (FIRMWARE_BASE, FIRMWARE_SIZE, true),
        (CONFIG_BLOCK_BASE, CONFIG_BLOCK_SIZE, false),
    ];

    fn build(ctx: &mut MachineContext<'_>, saved: Option<&MachineState>) -> Result<Self> {
        let apple = register_apple_devices(
            ctx.bus,
            ctx.memory,
            ctx.irq,
            ctx.root_disk,
            ctx.aux_disk.clone(),
        );
        let config = ctx.config;
        let mut gpu = None;
        let restored_gpu = match saved {
            None => None,
            Some(MachineState::VmappleV1 { rtc, aes, pvg }) => {
                ensure!(
                    pvg.is_some() == config.devices.has(nai_protocol::Device::Gpu),
                    "snapshot PVG mismatch"
                );
                apple.avp_rtc.set_offset_secs(*rtc);
                apple.aes0.restore_state(aes);
                pvg.as_ref()
            }
            _ => anyhow::bail!("wrong Vmapple snapshot"),
        };
        if config.devices.has(nai_protocol::Device::Gpu) {
            let bus = &mut *ctx.bus;
            let memory = ctx.memory;
            let irq = ctx.irq;

            let display_mode = config.devices.display().then(|| {
                if let Some(gs) = restored_gpu {
                    (
                        gs.display_width,
                        gs.display_height,
                        gs.effective_display_scale(),
                    )
                } else {
                    let (w, h) = config.devices.display_size();
                    let hidpi = config.devices.hidpi();
                    let (pw, ph) = nai_gpu::logical_to_physical_dims(w, h, hidpi);
                    (pw, ph, if hidpi { 2 } else { 1 })
                }
            });
            let subsystem = ParavirtGpuSubsystem::new_with_optional_display(
                memory.ram.guest_base(),
                memory.ram.size(),
                memory.ram.hva_ptr() as *mut std::ffi::c_void,
                Arc::clone(irq),
                SPI_GFX,
                SPI_IOSFC,
                display_mode,
                restored_gpu,
            )
            .context("initialize ParavirtualizedGraphics subsystem for vmapple")?;
            let process_isolation = subsystem.process_isolation_enabled();
            let remote_gpu_mappings_possible = subsystem.remote_gpu_mappings_possible();
            if process_isolation || remote_gpu_mappings_possible {
                // Keep remote ParavirtualizedGraphicsGPUTask xpc_shmem mappings coherent with
                // guest RAM on snapshot forks: anonymous holes still reclaim via
                // MADV_FREE_REUSABLE, while file-backed COW segments skip VM_FLAGS_OVERWRITE.
                memory.set_allow_cow_overwrite(false);
            }
            bus.register(APV_GFX_BASE, APV_GFX_SIZE, subsystem.gfx_mmio());
            bus.register(APV_IOSFC_BASE, APV_IOSFC_SIZE, subsystem.iosfc_mmio());
            tracing::info!(
                ?display_mode,
                restored = restored_gpu.is_some(),
                process_isolation,
                remote_gpu_mappings_possible,
                allow_cow_overwrite = !(process_isolation || remote_gpu_mappings_possible),
                "registered ParavirtualizedGraphics (/arm-io/gfx @ 0x{:x}, /arm-io/iosurface-mapper @ 0x{:x})",
                APV_GFX_BASE,
                APV_IOSFC_BASE
            );
            gpu = Some(subsystem);
        }
        Ok(Self { apple, gpu })
    }
    fn pause(&self) {
        if let Some(g) = &self.gpu {
            g.pause()
        }
    }
    fn resume(&self) {
        if let Some(g) = &self.gpu {
            g.unpause()
        }
    }
    fn save_paused(&self) -> Result<MachineState> {
        let pvg = if let Some(g) = &self.gpu {
            // willSuspend pauses PGDisplay internally and asserts on a second pause.
            // Keep vCPUs stopped, drain the old PG device and pause its replacement.
            g.unpause();
            let state = g.suspend_and_save(true)?;
            g.pause();
            Some(state)
        } else {
            None
        };
        Ok(MachineState::VmappleV1 {
            rtc: self.apple.avp_rtc.offset_secs(),
            aes: self.apple.aes0.save_state(),
            pvg,
        })
    }
    fn attach_disks(
        ctx: &MachineContext<'_>,
        add_virtio: &mut machine::AddVirtio<'_>,
    ) -> Arc<VirtioBlkBackend> {
        if let Some(aux) = ctx.aux_disk.clone() {
            add_virtio(
                "aux",
                Arc::new(VirtioBlkBackend::new(aux, AppleBlkVariant::Aux, "nai-aux")),
            );
        }
        Arc::new(VirtioBlkBackend::new(
            ctx.root_disk.clone(),
            AppleBlkVariant::Root,
            "nai-root",
        ))
    }
    fn attach_console(
        &self,
        _ctx: &MachineContext<'_>,
        add_virtio: &mut machine::AddVirtio<'_>,
    ) -> Result<machine::Console> {
        let (input_kbd, input_ptr) = attach_inputs(add_virtio);
        let display = self
            .gpu
            .clone()
            .map(DisplayBackend::ParavirtualizedGraphics);
        Ok(machine::Console {
            input_kbd: Some(input_kbd),
            input_ptr: Some(input_ptr),
            display,
        })
    }
    fn boot(vm: &VmMachine<Self>) -> Result<BootHandover> {
        vm.boot_ambrosia()
    }
}

pub(super) struct AppleDevices {
    pub avp_rtc: Arc<AvpRtc>,
    pub aes0: Arc<AesDevice>,
}

fn register_apple_devices(
    bus: &mut MmioBus,
    memory: &Arc<MachineMemory>,
    irq: &Arc<dyn IrqSink>,
    root_disk: &Arc<dyn BlockBackend>,
    aux_disk: Option<Arc<dyn BlockBackend>>,
) -> AppleDevices {
    let avp_rtc = Arc::new(AvpRtc::new());
    let gpio = Arc::new(GpioDevice::new(Arc::clone(irq), SPI_GPIO));
    bus.register(GPIO_BASE, GPIO_SIZE, gpio);

    let bdif = Arc::new(BdifDevice::new(
        memory.clone(),
        Arc::clone(root_disk),
        aux_disk.clone(),
    ));
    let aes0 = Arc::new(AesDevice::new(memory.clone(), Arc::clone(irq), SPI_AES1));
    let aes1 = Arc::new(Aes2Device);

    bus.register(
        DMA_DOORBELL_BASE,
        DMA_DOORBELL_SIZE,
        Arc::new(DmaConfigDoorbell::new()),
    );
    bus.register(BDIF_BASE, BDIF_SIZE, bdif);
    bus.register(VMAPPLE_AES0_BASE, VMAPPLE_AES_SIZE, aes0.clone());
    bus.register(VMAPPLE_AES1_BASE, VMAPPLE_AES_SIZE, aes1);
    bus.register(AVP_RTC_BASE, AVP_RTC_SIZE, avp_rtc.clone());
    bus.register(
        AVP_SEALED_REGS_BASE,
        AVP_SEALED_REGS_SIZE,
        Arc::new(AvpSealedRegs::new()),
    );

    AppleDevices { avp_rtc, aes0 }
}

// Vmapple v1 assigns the Apple HID bridge the slot immediately before the tablet.
fn attach_inputs(add: &mut machine::AddVirtio<'_>) -> (VirtioInputHandle, VirtioInputHandle) {
    let kbd = Arc::new(AvpHidKeyboardBackend::new());
    let kbd_dev = add("keyboard", kbd.clone());
    let ptr = Arc::new(VirtioInputBackend::new(VirtioInputKind::Tablet));
    let ptr_dev = add("pointer", ptr.clone());
    tracing::info!(
        kbd_slot = kbd_dev.dev_index,
        ptr_slot = ptr_dev.dev_index,
        "registered avp-hid keyboard+trackpad bridge and virtio-input absolute tablet"
    );
    (
        VirtioInputHandle::new_avp_keyboard(kbd, kbd_dev),
        VirtioInputHandle::new(ptr, ptr_dev),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmapple_v1_hid_pci_order() -> Result<()> {
        let layout = Vmapple::LAYOUT;
        let ram = CanonicalMemory::allocate(layout.ram_base, 0x4000)?;
        let memory = Arc::new(MachineMemory::new_with_options(ram, None, layout.dax, &[])?);
        let mut slots = Vec::new();
        attach_inputs(&mut |id, backend| {
            let index = slots.len() as u8 + 1;
            let spi = layout.pci_intid + u32::from(index);
            let dev = Arc::new(VirtioPciDevice::new(
                index,
                layout.pci_mmio + u64::from(index - 1) * VirtioPciDevice::BAR0_SIZE,
                backend,
                memory.clone(),
                Arc::new(nai_devices::NullIrqSink),
                spi,
            ));
            slots.push(PciSlot::capture(id, dev.as_ref(), spi));
            dev
        });
        assert_eq!(
            slots
                .iter()
                .map(|s| (s.id.as_str(), s.vendor_device))
                .collect::<Vec<_>>(),
            [("keyboard", 0x1a04_106b), ("pointer", 0x1052_1af4)]
        );
        Ok(())
    }
}
