//! Raw FFI bindings for Apple Silicon `Hypervisor.framework` (macOS 15+).

#![allow(non_camel_case_types, dead_code)]

use std::ffi::c_void;

pub type hv_return_t = i32;
pub type hv_ipa_t = u64;
pub type hv_vcpu_t = u64;
pub type hv_memory_flags_t = u64;
pub type hv_vm_config_t = *mut c_void;
pub type hv_vcpu_config_t = *mut c_void;
pub type hv_gic_config_t = *mut c_void;
pub type hv_gic_state_t = *mut c_void;

pub const HV_MEMORY_READ: hv_memory_flags_t = 1 << 0;
pub const HV_MEMORY_WRITE: hv_memory_flags_t = 1 << 1;
pub const HV_MEMORY_EXEC: hv_memory_flags_t = 1 << 2;
pub const HV_MEMORY_RWX: hv_memory_flags_t = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;
pub const HV_UNSUPPORTED: hv_return_t = 0xfae9_400fu32 as i32;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum hv_exit_reason_t {
    Canceled = 0,
    Exception = 1,
    VtimerActivated = 2,
    Unknown = 3,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct hv_vcpu_exit_exception_t {
    pub syndrome: u64,
    pub virtual_address: u64,
    pub physical_address: hv_ipa_t,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct hv_vcpu_exit_t {
    pub reason: hv_exit_reason_t,
    pub exception: hv_vcpu_exit_exception_t,
}

#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct hv_simd_fp_uchar16_t(pub [u8; 16]);

/// `hv_reg_t` (`Hypervisor/hv_vcpu_types.h`).
pub const HV_REG_X0: u32 = 0;
pub const HV_REG_X30: u32 = 30;
pub const HV_REG_PC: u32 = 31;
pub const HV_REG_FPCR: u32 = 32;
pub const HV_REG_FPSR: u32 = 33;
pub const HV_REG_CPSR: u32 = 34;

/// `hv_sys_reg_t` (`Hypervisor/hv_vcpu_types.h`).
pub const HV_SYS_REG_MIDR_EL1: u16 = 0xc000;
pub const HV_SYS_REG_MPIDR_EL1: u16 = 0xc005;
pub const HV_SYS_REG_SCTLR_EL1: u16 = 0xc080;
pub const HV_SYS_REG_ACTLR_EL1: u16 = 0xc081;
pub const HV_SYS_REG_CPACR_EL1: u16 = 0xc082;
pub const HV_SYS_REG_TTBR0_EL1: u16 = 0xc100;
pub const HV_SYS_REG_TTBR1_EL1: u16 = 0xc101;
pub const HV_SYS_REG_TCR_EL1: u16 = 0xc102;
pub const HV_SYS_REG_APIAKEYLO_EL1: u16 = 0xc108;
pub const HV_SYS_REG_APIAKEYHI_EL1: u16 = 0xc109;
pub const HV_SYS_REG_APIBKEYLO_EL1: u16 = 0xc10a;
pub const HV_SYS_REG_APIBKEYHI_EL1: u16 = 0xc10b;
pub const HV_SYS_REG_APDAKEYLO_EL1: u16 = 0xc110;
pub const HV_SYS_REG_APDAKEYHI_EL1: u16 = 0xc111;
pub const HV_SYS_REG_APDBKEYLO_EL1: u16 = 0xc112;
pub const HV_SYS_REG_APDBKEYHI_EL1: u16 = 0xc113;
pub const HV_SYS_REG_APGAKEYLO_EL1: u16 = 0xc118;
pub const HV_SYS_REG_APGAKEYHI_EL1: u16 = 0xc119;
pub const HV_SYS_REG_SPSR_EL1: u16 = 0xc200;
pub const HV_SYS_REG_ELR_EL1: u16 = 0xc201;
pub const HV_SYS_REG_SP_EL0: u16 = 0xc208;
pub const HV_SYS_REG_AFSR0_EL1: u16 = 0xc288;
pub const HV_SYS_REG_AFSR1_EL1: u16 = 0xc289;
pub const HV_SYS_REG_ESR_EL1: u16 = 0xc290;
pub const HV_SYS_REG_FAR_EL1: u16 = 0xc300;
pub const HV_SYS_REG_PAR_EL1: u16 = 0xc3a0;
pub const HV_SYS_REG_MAIR_EL1: u16 = 0xc510;
pub const HV_SYS_REG_AMAIR_EL1: u16 = 0xc518;
pub const HV_SYS_REG_VBAR_EL1: u16 = 0xc600;
pub const HV_SYS_REG_CONTEXTIDR_EL1: u16 = 0xc681;
pub const HV_SYS_REG_TPIDR_EL1: u16 = 0xc684;
pub const HV_SYS_REG_CNTKCTL_EL1: u16 = 0xc708;
pub const HV_SYS_REG_CSSELR_EL1: u16 = 0xd000;
pub const HV_SYS_REG_TPIDR_EL0: u16 = 0xde82;
pub const HV_SYS_REG_TPIDRRO_EL0: u16 = 0xde83;
pub const HV_SYS_REG_CNTP_TVAL_EL0: u16 = 0xdf10;
pub const HV_SYS_REG_CNTP_CTL_EL0: u16 = 0xdf11;
pub const HV_SYS_REG_CNTP_CVAL_EL0: u16 = 0xdf12;
pub const HV_SYS_REG_CNTV_CTL_EL0: u16 = 0xdf19;
pub const HV_SYS_REG_CNTV_CVAL_EL0: u16 = 0xdf1a;
pub const HV_SYS_REG_SP_EL1: u16 = 0xe208;
pub const HV_SYS_REG_MDSCR_EL1: u16 = 0x8012;
pub const HV_SYS_REG_MDCCINT_EL1: u16 = 0x8010;
pub const HV_SYS_REG_SMPRI_EL1: u16 = 0xc094;
pub const HV_SYS_REG_SMCR_EL1: u16 = 0xc096;
pub const HV_SYS_REG_TPIDR2_EL0: u16 = 0xde85;

/// Ordered list of all 10 Pointer Authentication key halves (5 keys).
pub const PAC_KEY_SYS_REGS: [u16; 10] = [
    HV_SYS_REG_APIAKEYLO_EL1,
    HV_SYS_REG_APIAKEYHI_EL1,
    HV_SYS_REG_APIBKEYLO_EL1,
    HV_SYS_REG_APIBKEYHI_EL1,
    HV_SYS_REG_APDAKEYLO_EL1,
    HV_SYS_REG_APDAKEYHI_EL1,
    HV_SYS_REG_APDBKEYLO_EL1,
    HV_SYS_REG_APDBKEYHI_EL1,
    HV_SYS_REG_APGAKEYLO_EL1,
    HV_SYS_REG_APGAKEYHI_EL1,
];

/// Complete set of EL1/EL0 architectural sysregs preserved across snapshot/restore.
pub const SNAPSHOT_SYS_REGS: &[u16] = &[
    HV_SYS_REG_MPIDR_EL1,
    HV_SYS_REG_SCTLR_EL1,
    HV_SYS_REG_CPACR_EL1,
    HV_SYS_REG_TTBR0_EL1,
    HV_SYS_REG_TTBR1_EL1,
    HV_SYS_REG_TCR_EL1,
    HV_SYS_REG_APIAKEYLO_EL1,
    HV_SYS_REG_APIAKEYHI_EL1,
    HV_SYS_REG_APIBKEYLO_EL1,
    HV_SYS_REG_APIBKEYHI_EL1,
    HV_SYS_REG_APDAKEYLO_EL1,
    HV_SYS_REG_APDAKEYHI_EL1,
    HV_SYS_REG_APDBKEYLO_EL1,
    HV_SYS_REG_APDBKEYHI_EL1,
    HV_SYS_REG_APGAKEYLO_EL1,
    HV_SYS_REG_APGAKEYHI_EL1,
    HV_SYS_REG_SPSR_EL1,
    HV_SYS_REG_ELR_EL1,
    HV_SYS_REG_SP_EL0,
    HV_SYS_REG_AFSR0_EL1,
    HV_SYS_REG_AFSR1_EL1,
    HV_SYS_REG_ESR_EL1,
    HV_SYS_REG_FAR_EL1,
    HV_SYS_REG_PAR_EL1,
    HV_SYS_REG_MAIR_EL1,
    HV_SYS_REG_AMAIR_EL1,
    HV_SYS_REG_VBAR_EL1,
    HV_SYS_REG_CONTEXTIDR_EL1,
    HV_SYS_REG_TPIDR_EL1,
    HV_SYS_REG_CNTKCTL_EL1,
    HV_SYS_REG_CSSELR_EL1,
    HV_SYS_REG_TPIDR_EL0,
    HV_SYS_REG_TPIDRRO_EL0,
    HV_SYS_REG_CNTV_CTL_EL0,
    HV_SYS_REG_CNTV_CVAL_EL0,
    HV_SYS_REG_CNTP_CTL_EL0,
    HV_SYS_REG_CNTP_CVAL_EL0,
    HV_SYS_REG_SP_EL1,
    HV_SYS_REG_MDSCR_EL1,
    HV_SYS_REG_MDCCINT_EL1,
    HV_SYS_REG_SMPRI_EL1,
    HV_SYS_REG_SMCR_EL1,
    HV_SYS_REG_TPIDR2_EL0,
];

/// `hv_gic_icc_reg_t` (`Hypervisor/hv_gic_types.h`).
pub const HV_GIC_ICC_REG_PMR_EL1: u16 = 0xc230;
pub const HV_GIC_ICC_REG_BPR0_EL1: u16 = 0xc643;
pub const HV_GIC_ICC_REG_AP0R0_EL1: u16 = 0xc644;
pub const HV_GIC_ICC_REG_AP1R0_EL1: u16 = 0xc648;
pub const HV_GIC_ICC_REG_RPR_EL1: u16 = 0xc65b;
pub const HV_GIC_ICC_REG_BPR1_EL1: u16 = 0xc663;
pub const HV_GIC_ICC_REG_CTLR_EL1: u16 = 0xc664;
pub const HV_GIC_ICC_REG_SRE_EL1: u16 = 0xc665;
pub const HV_GIC_ICC_REG_IGRPEN0_EL1: u16 = 0xc666;
pub const HV_GIC_ICC_REG_IGRPEN1_EL1: u16 = 0xc667;

/// Per-vCPU GIC CPU interface registers required alongside `hv_gic_state_create`/`hv_gic_set_state`.
pub const SNAPSHOT_GIC_ICC_REGS: &[u16] = &[
    HV_GIC_ICC_REG_PMR_EL1,
    HV_GIC_ICC_REG_BPR0_EL1,
    HV_GIC_ICC_REG_AP0R0_EL1,
    HV_GIC_ICC_REG_AP1R0_EL1,
    HV_GIC_ICC_REG_RPR_EL1,
    HV_GIC_ICC_REG_BPR1_EL1,
    HV_GIC_ICC_REG_CTLR_EL1,
    HV_GIC_ICC_REG_SRE_EL1,
    HV_GIC_ICC_REG_IGRPEN0_EL1,
    HV_GIC_ICC_REG_IGRPEN1_EL1,
];

#[cfg(target_os = "macos")]
extern "C" {
    pub fn os_release(object: *mut c_void);

    // VM lifecycle & GPA mappings
    pub fn hv_vm_get_max_vcpu_count(max_vcpu_count: *mut u32) -> hv_return_t;
    pub fn hv_vm_create(config: hv_vm_config_t) -> hv_return_t;
    pub fn hv_vm_destroy() -> hv_return_t;
    pub fn hv_vm_map(
        addr: *mut c_void,
        ipa: hv_ipa_t,
        size: usize,
        flags: hv_memory_flags_t,
    ) -> hv_return_t;
    pub fn hv_vm_unmap(ipa: hv_ipa_t, size: usize) -> hv_return_t;
    pub fn hv_vm_protect(ipa: hv_ipa_t, size: usize, flags: hv_memory_flags_t) -> hv_return_t;

    // vCPU lifecycle & execution
    pub fn hv_vcpu_create(
        vcpu: *mut hv_vcpu_t,
        exit: *mut *const hv_vcpu_exit_t,
        config: hv_vcpu_config_t,
    ) -> hv_return_t;
    pub fn hv_vcpu_destroy(vcpu: hv_vcpu_t) -> hv_return_t;
    pub fn hv_vcpu_run(vcpu: hv_vcpu_t) -> hv_return_t;
    pub fn hv_vcpus_exit(vcpus: *const hv_vcpu_t, vcpu_count: u32) -> hv_return_t;

    // vCPU registers
    pub fn hv_vcpu_get_reg(vcpu: hv_vcpu_t, reg: u32, value: *mut u64) -> hv_return_t;
    pub fn hv_vcpu_set_reg(vcpu: hv_vcpu_t, reg: u32, value: u64) -> hv_return_t;
    pub fn hv_vcpu_get_simd_fp_reg(
        vcpu: hv_vcpu_t,
        reg: u32,
        value: *mut hv_simd_fp_uchar16_t,
    ) -> hv_return_t;
    pub fn hv_vcpu_set_simd_fp_reg(
        vcpu: hv_vcpu_t,
        reg: u32,
        value: hv_simd_fp_uchar16_t,
    ) -> hv_return_t;
    pub fn hv_vcpu_get_sys_reg(vcpu: hv_vcpu_t, reg: u16, value: *mut u64) -> hv_return_t;
    pub fn hv_vcpu_set_sys_reg(vcpu: hv_vcpu_t, reg: u16, value: u64) -> hv_return_t;
    pub fn hv_vcpu_get_vtimer_mask(vcpu: hv_vcpu_t, masked: *mut bool) -> hv_return_t;
    pub fn hv_vcpu_set_vtimer_mask(vcpu: hv_vcpu_t, masked: bool) -> hv_return_t;
    pub fn hv_vcpu_get_vtimer_offset(vcpu: hv_vcpu_t, offset: *mut u64) -> hv_return_t;
    pub fn hv_vcpu_set_vtimer_offset(vcpu: hv_vcpu_t, offset: u64) -> hv_return_t;
}

// Native GICv3 (macOS 15+): resolved dynamically via `dlsym` so binaries link cleanly
// against Nixpkgs's pure macOS 14 SDK while using native GICv3 on macOS 15+ hosts.
#[allow(non_snake_case)]
mod gic_dyn {
    use super::*;
    use std::sync::OnceLock;

    struct GicFns {
        config_create: Option<unsafe extern "C" fn() -> hv_gic_config_t>,
        config_set_distributor_base:
            Option<unsafe extern "C" fn(hv_gic_config_t, hv_ipa_t) -> hv_return_t>,
        config_set_redistributor_base:
            Option<unsafe extern "C" fn(hv_gic_config_t, hv_ipa_t) -> hv_return_t>,
        get_redistributor_base:
            Option<unsafe extern "C" fn(hv_vcpu_t, *mut hv_ipa_t) -> hv_return_t>,
        config_set_msi_region_base:
            Option<unsafe extern "C" fn(hv_gic_config_t, hv_ipa_t) -> hv_return_t>,
        config_set_msi_interrupt_range:
            Option<unsafe extern "C" fn(hv_gic_config_t, u32, u32) -> hv_return_t>,
        create: Option<unsafe extern "C" fn(hv_gic_config_t) -> hv_return_t>,
        set_spi: Option<unsafe extern "C" fn(u32, bool) -> hv_return_t>,
        send_msi: Option<unsafe extern "C" fn(hv_ipa_t, u32) -> hv_return_t>,
        get_icc_reg: Option<unsafe extern "C" fn(hv_vcpu_t, u16, *mut u64) -> hv_return_t>,
        set_icc_reg: Option<unsafe extern "C" fn(hv_vcpu_t, u16, u64) -> hv_return_t>,
        state_create: Option<unsafe extern "C" fn() -> hv_gic_state_t>,
        state_get_size: Option<unsafe extern "C" fn(hv_gic_state_t, *mut usize) -> hv_return_t>,
        state_get_data: Option<unsafe extern "C" fn(hv_gic_state_t, *mut c_void) -> hv_return_t>,
        set_state: Option<unsafe extern "C" fn(*const c_void, usize) -> hv_return_t>,
        reset: Option<unsafe extern "C" fn() -> hv_return_t>,
    }

    static FNS: OnceLock<GicFns> = OnceLock::new();

    unsafe fn sym<T>(handle: *mut c_void, name: &[u8]) -> Option<T> {
        let p = libc::dlsym(handle, name.as_ptr() as *const libc::c_char);
        if p.is_null() {
            None
        } else {
            Some(std::mem::transmute_copy(&p))
        }
    }

    fn fns() -> &'static GicFns {
        FNS.get_or_init(|| unsafe {
            let path = b"/System/Library/Frameworks/Hypervisor.framework/Hypervisor\0";
            let h = libc::dlopen(path.as_ptr() as *const libc::c_char, libc::RTLD_LAZY);
            let handle = if h.is_null() { libc::RTLD_DEFAULT } else { h };
            GicFns {
                config_create: sym(handle, b"hv_gic_config_create\0"),
                config_set_distributor_base: sym(handle, b"hv_gic_config_set_distributor_base\0"),
                config_set_redistributor_base: sym(
                    handle,
                    b"hv_gic_config_set_redistributor_base\0",
                ),
                get_redistributor_base: sym(handle, b"hv_gic_get_redistributor_base\0"),
                config_set_msi_region_base: sym(handle, b"hv_gic_config_set_msi_region_base\0"),
                config_set_msi_interrupt_range: sym(
                    handle,
                    b"hv_gic_config_set_msi_interrupt_range\0",
                ),
                create: sym(handle, b"hv_gic_create\0"),
                set_spi: sym(handle, b"hv_gic_set_spi\0"),
                send_msi: sym(handle, b"hv_gic_send_msi\0"),
                get_icc_reg: sym(handle, b"hv_gic_get_icc_reg\0"),
                set_icc_reg: sym(handle, b"hv_gic_set_icc_reg\0"),
                state_create: sym(handle, b"hv_gic_state_create\0"),
                state_get_size: sym(handle, b"hv_gic_state_get_size\0"),
                state_get_data: sym(handle, b"hv_gic_state_get_data\0"),
                set_state: sym(handle, b"hv_gic_set_state\0"),
                reset: sym(handle, b"hv_gic_reset\0"),
            }
        })
    }

    /// # Safety
    ///
    /// The returned handle is owned by Hypervisor.framework and may only be used with
    /// the `hv_gic_config_*` functions. It must not be accessed after being passed to
    /// [`hv_gic_create`].
    pub unsafe fn hv_gic_config_create() -> hv_gic_config_t {
        fns()
            .config_create
            .map(|f| f())
            .unwrap_or(std::ptr::null_mut())
    }
    /// # Safety
    ///
    /// `config` must be a live handle returned by [`hv_gic_config_create`], and the memory
    /// at `distributor_base` must be reserved for the GIC distributor before
    /// [`hv_gic_create`] is called.
    pub unsafe fn hv_gic_config_set_distributor_base(
        config: hv_gic_config_t,
        distributor_base: hv_ipa_t,
    ) -> hv_return_t {
        fns()
            .config_set_distributor_base
            .map(|f| f(config, distributor_base))
            .unwrap_or(HV_UNSUPPORTED)
    }
    /// # Safety
    ///
    /// `config` must be a live handle returned by [`hv_gic_config_create`], and the memory
    /// at `redistributor_base` must be reserved for the GIC redistributors before
    /// [`hv_gic_create`] is called.
    pub unsafe fn hv_gic_config_set_redistributor_base(
        config: hv_gic_config_t,
        redistributor_base: hv_ipa_t,
    ) -> hv_return_t {
        fns()
            .config_set_redistributor_base
            .map(|f| f(config, redistributor_base))
            .unwrap_or(HV_UNSUPPORTED)
    }
    /// # Safety
    ///
    /// `vcpu` must be a live vCPU handle and `base` must be a valid pointer to writable
    /// memory for one `hv_ipa_t`.
    pub unsafe fn hv_gic_get_redistributor_base(
        vcpu: hv_vcpu_t,
        base: *mut hv_ipa_t,
    ) -> hv_return_t {
        fns()
            .get_redistributor_base
            .map(|f| f(vcpu, base))
            .unwrap_or(HV_UNSUPPORTED)
    }

    /// # Safety
    ///
    /// `config` must be a live handle returned by [`hv_gic_config_create`], and the memory
    /// at `msi_base` must be reserved for the GIC MSI frame before [`hv_gic_create`] is
    /// called.
    pub unsafe fn hv_gic_config_set_msi_region_base(
        config: hv_gic_config_t,
        msi_base: hv_ipa_t,
    ) -> hv_return_t {
        fns()
            .config_set_msi_region_base
            .map(|f| f(config, msi_base))
            .unwrap_or(HV_UNSUPPORTED)
    }
    /// # Safety
    ///
    /// `config` must be a live handle returned by [`hv_gic_config_create`], and the INTID
    /// range must be valid and unused by other devices in the VM.
    pub unsafe fn hv_gic_config_set_msi_interrupt_range(
        config: hv_gic_config_t,
        msi_intid_base: u32,
        msi_intid_count: u32,
    ) -> hv_return_t {
        fns()
            .config_set_msi_interrupt_range
            .map(|f| f(config, msi_intid_base, msi_intid_count))
            .unwrap_or(HV_UNSUPPORTED)
    }
    /// # Safety
    ///
    /// `config` must be a live handle returned by [`hv_gic_config_create`], and no GIC may
    /// already have been created for the current VM. The handle is consumed on success.
    pub unsafe fn hv_gic_create(config: hv_gic_config_t) -> hv_return_t {
        fns().create.map(|f| f(config)).unwrap_or(HV_UNSUPPORTED)
    }
    /// # Safety
    ///
    /// The GIC must have been created for the current VM, and `intid` must identify a valid
    /// SPI wired by that VM's interrupt configuration.
    pub unsafe fn hv_gic_set_spi(intid: u32, level: bool) -> hv_return_t {
        fns()
            .set_spi
            .map(|f| f(intid, level))
            .unwrap_or(HV_UNSUPPORTED)
    }
    /// # Safety
    ///
    /// The GIC must have been created for the current VM, and `address` must lie inside the
    /// MSI region configured for that GIC.
    pub unsafe fn hv_gic_send_msi(address: hv_ipa_t, intid: u32) -> hv_return_t {
        fns()
            .send_msi
            .map(|f| f(address, intid))
            .unwrap_or(HV_UNSUPPORTED)
    }
    /// # Safety
    ///
    /// `vcpu` must be a live vCPU handle and `value` must be a valid pointer to writable
    /// memory for one `u64`.
    pub unsafe fn hv_gic_get_icc_reg(vcpu: hv_vcpu_t, reg: u16, value: *mut u64) -> hv_return_t {
        fns()
            .get_icc_reg
            .map(|f| f(vcpu, reg, value))
            .unwrap_or(HV_UNSUPPORTED)
    }
    /// # Safety
    ///
    /// `vcpu` must be a live vCPU handle.
    pub unsafe fn hv_gic_set_icc_reg(vcpu: hv_vcpu_t, reg: u16, value: u64) -> hv_return_t {
        fns()
            .set_icc_reg
            .map(|f| f(vcpu, reg, value))
            .unwrap_or(HV_UNSUPPORTED)
    }
    /// # Safety
    ///
    /// The returned handle is owned by Hypervisor.framework and may only be used with the
    /// `hv_gic_state_*` functions. It must be released with the framework's matching destroy
    /// function once it is no longer needed.
    pub unsafe fn hv_gic_state_create() -> hv_gic_state_t {
        fns()
            .state_create
            .map(|f| f())
            .unwrap_or(std::ptr::null_mut())
    }
    /// # Safety
    ///
    /// `state` must be a live handle returned by [`hv_gic_state_create`], and `size` must be
    /// a valid pointer to writable memory for one `usize`.
    pub unsafe fn hv_gic_state_get_size(state: hv_gic_state_t, size: *mut usize) -> hv_return_t {
        fns()
            .state_get_size
            .map(|f| f(state, size))
            .unwrap_or(HV_UNSUPPORTED)
    }
    /// # Safety
    ///
    /// `state` must be a live handle returned by [`hv_gic_state_create`], and `data` must
    /// point to a writable buffer at least as large as the size reported by
    /// [`hv_gic_state_get_size`].
    pub unsafe fn hv_gic_state_get_data(state: hv_gic_state_t, data: *mut c_void) -> hv_return_t {
        fns()
            .state_get_data
            .map(|f| f(state, data))
            .unwrap_or(HV_UNSUPPORTED)
    }
    /// # Safety
    ///
    /// `data` must point to `size` readable bytes containing a valid GIC state captured by
    /// [`hv_gic_state_get_data`], and no vCPU may be running while the state is installed.
    pub unsafe fn hv_gic_set_state(data: *const c_void, size: usize) -> hv_return_t {
        fns()
            .set_state
            .map(|f| f(data, size))
            .unwrap_or(HV_UNSUPPORTED)
    }
    #[allow(dead_code)]
    /// # Safety
    ///
    /// A GIC must have been created for the current VM, and no vCPU may be running while it
    /// is reset.
    pub unsafe fn hv_gic_reset() -> hv_return_t {
        fns().reset.map(|f| f()).unwrap_or(HV_UNSUPPORTED)
    }
}

pub use gic_dyn::*;
