//! `nai-vmm-vphone`: Apple Silicon iOS / iPadOS VMM for `nai`.
//!
//! Exposes the same `control.sock` JSON-RPC surface as `nai-vmm` (`status`, `display_info`,
//! `display_subscribe`, `screenshot`, `input_*`, `balloon_set_target`, `pause`, `resume`,
//! `shutdown`) plus `dial.sock` (`VmUserspaceNat`) and `vsock.sock`.

pub mod config;
pub mod control_sock;
pub mod ffi;
pub mod host_disk;
pub mod input;
pub mod net_bridge;
pub mod snapshot;
pub mod state;
