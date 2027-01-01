//! In-process vPhone block backend (`host://root`).
//! The hypervisor retains its block cache, write ordering, barriers, and snapshot boundaries.

use nai_storage::{BlockBackend, OverlayBdBackend};
use std::ffi::{c_int, c_void};

/// Called by `libvphone_hv` block worker threads. `ctx` borrows an `OverlayBdBackend`
/// held alive from before `HvSession` creation until after `nai_vphone_hv_destroy` joins
/// all I/O workers.
///
/// # Safety
/// `ctx` must be null or point to a live `OverlayBdBackend`, and for `READ`/`WRITE` (`0`/`1`)
/// `data` must be valid for `len` bytes for the duration of the call.
pub unsafe extern "C" fn transfer(
    ctx: *mut c_void,
    op: u8,
    offset: u64,
    data: *mut c_void,
    len: u32,
) -> c_int {
    if ctx.is_null() || (matches!(op, 0 | 1) && (data.is_null() || len == 0)) {
        return libc::EINVAL;
    }
    let backend = unsafe { &*ctx.cast::<OverlayBdBackend>() };
    if offset
        .checked_add(u64::from(len))
        .is_none_or(|end| end > backend.capacity_bytes())
    {
        return libc::EINVAL;
    }
    let size = len as usize;
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let result = match op {
            0 => {
                let buffer = data.cast::<u8>();
                unsafe { buffer.write_bytes(0, size) };
                backend.read_at(offset, unsafe {
                    std::slice::from_raw_parts_mut(buffer, size)
                })
            }
            1 => backend.write_at(offset, unsafe {
                std::slice::from_raw_parts(data.cast::<u8>(), size)
            }),
            2 => backend.flush_open_files(),
            4 => backend.discard(offset, size),
            5 => backend.write_zeroes(offset, size),
            _ => return libc::ENOTSUP,
        };
        match result {
            Ok(()) => 0,
            Err(error) => {
                tracing::warn!(op, offset, len, %error, "host disk I/O failed");
                libc::EIO
            }
        }
    }))
    .unwrap_or(libc::EIO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null_mut;

    #[test]
    fn direct_transfers_preserve_data_and_enforce_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let cap = 4 << 20;
        let disk = OverlayBdBackend::create_and_open(
            &dir.path().join("upper"),
            &[],
            cap,
            512,
            "none",
            None,
        )
        .unwrap();
        let ctx = std::ptr::from_ref(&disk).cast_mut().cast::<c_void>();
        let mut bytes = vec![0x42_u8; 128 * 1024];
        let n = bytes.len() as u32;
        let buf = bytes.as_mut_ptr().cast::<c_void>();
        unsafe {
            assert_eq!(transfer(ctx, 1, 512, buf, n), 0);
            assert_eq!(transfer(ctx, 2, 0, null_mut(), 0), 0);
            bytes.fill(0);
            assert_eq!(transfer(ctx, 0, 512, buf, n), 0);
            assert!(bytes.iter().all(|&v| v == 0x42));
            assert_eq!(transfer(ctx, 4, 512, null_mut(), 4096), 0);
            assert_eq!(transfer(ctx, 5, 4608, null_mut(), 4096), 0);
            assert_eq!(transfer(ctx, 0, 512, buf, n), 0);
            assert!(bytes[..8192].iter().all(|&v| v == 0));
            assert!(bytes[8192..].iter().all(|&v| v == 0x42));
            assert_eq!(transfer(ctx, 0, cap, buf, n), libc::EINVAL);
            assert_eq!(transfer(ctx, 1, u64::MAX, buf, n), libc::EINVAL);
            assert_eq!(transfer(ctx, 0, 0, null_mut(), n), libc::EINVAL);
            assert_eq!(transfer(ctx, 8, 0, null_mut(), 0), libc::ENOTSUP);
            assert_eq!(transfer(null_mut(), 2, 0, null_mut(), 0), libc::EINVAL);
        }
    }
}
