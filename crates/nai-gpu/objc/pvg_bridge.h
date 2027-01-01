#ifndef NAI_PVG_BRIDGE_H
#define NAI_PVG_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NAI_PVG_RING_SLOTS 3

typedef struct NaiPvgHandle NaiPvgHandle;

typedef void (*NaiIrqCallback)(void *ctx, uint32_t vector);

typedef struct NaiDisplayFrameInfo {
    uint32_t width;
    uint32_t height;
    uint64_t epoch;
    uint64_t frame_seq;
    uint64_t pts_ns;
    uint32_t active_slot;
    uint32_t surface_ids[NAI_PVG_RING_SLOTS];
    uint32_t scale_factor;
} NaiDisplayFrameInfo;

typedef void (*NaiFrameCallback)(void *ctx, const NaiDisplayFrameInfo *info);

typedef struct NaiCursorInfo {
    uint64_t       seq;
    bool           visible;
    bool           has_glyph;
    bool           non_premultiplied;
    uint32_t       width;
    uint32_t       height;
    uint32_t       hot_x;
    uint32_t       hot_y;
    uint64_t       glyph_hash;
    const uint8_t *rgba_data;
    size_t         rgba_len;
} NaiCursorInfo;

typedef void (*NaiCursorCallback)(void *ctx, const NaiCursorInfo *info);

typedef struct NaiPvgConfig {
    uint64_t ram_gpa;
    uint64_t ram_len;
    void    *ram_hva;
    uint64_t gfx_mmio_len;
    uint64_t iosfc_mmio_len;
    uint32_t display_width;
    uint32_t display_height;
    uint32_t display_refresh_hz;
    bool     display_hidpi;
    bool     display_enabled;
    uint32_t display_scale; /* 0 = infer from display_hidpi, 1..=3 = explicit scale */
    NaiIrqCallback    gfx_irq_cb;
    NaiIrqCallback    iosfc_irq_cb;
    void             *irq_ctx;
    NaiFrameCallback  frame_cb;
    void             *frame_ctx;
    NaiCursorCallback cursor_cb;
    void             *cursor_ctx;
    /* Optional initial restore blobs (NULL / 0 for cold boot). */
    const uint8_t *restore_pg_state;
    size_t         restore_pg_state_len;
    const uint8_t *restore_iosfc_state;
    size_t         restore_iosfc_state_len;
} NaiPvgConfig;

typedef struct NaiPvgStats {
    uint32_t width;
    uint32_t height;
    uint32_t scale_factor;
    uint64_t guest_present_count;
    uint64_t host_present_count;
    uint64_t gfx_irq_count;
    uint64_t iosfc_irq_count;
    uint64_t frame_seq;
    uint64_t epoch;
} NaiPvgStats;

NaiPvgHandle *nai_pvg_create(const NaiPvgConfig *cfg, char *err_buf, size_t err_buf_len);
void          nai_pvg_destroy(NaiPvgHandle *h);

uint32_t nai_pvg_gfx_read(NaiPvgHandle *h, uint64_t offset);
void     nai_pvg_gfx_write(NaiPvgHandle *h, uint64_t offset, uint32_t value);

uint64_t nai_pvg_iosfc_read(NaiPvgHandle *h, uint64_t offset);
void     nai_pvg_iosfc_write(NaiPvgHandle *h, uint64_t offset, uint64_t value);

void     nai_pvg_pause(NaiPvgHandle *h);
void     nai_pvg_unpause(NaiPvgHandle *h);

/*
 * Suspends PGDevice + saves PGIOSurfaceHostDevice state into newly malloc'd
 * buffers (*out_pg_buf / *out_iosfc_buf). Caller frees them with nai_pvg_free_buf.
 * If `recreate_for_live_resume` is true, immediately creates fresh PGDevice +
 * PGIOSurfaceHostDevice + PGDisplay restored from those exact blobs so the
 * running source VM can continue seamlessly after live snapshotting.
 */
bool nai_pvg_suspend_and_save(
    NaiPvgHandle *h,
    bool          recreate_for_live_resume,
    uint8_t     **out_pg_buf,
    size_t       *out_pg_len,
    uint8_t     **out_iosfc_buf,
    size_t       *out_iosfc_len,
    char         *err_buf,
    size_t        err_buf_len
);

void nai_pvg_free_buf(uint8_t *buf);

/* Writes the latest rendered compositor frame as a PNG to `path_utf8`. */
bool nai_pvg_capture_png(
    NaiPvgHandle *h,
    const char   *path_utf8,
    uint32_t     *out_width,
    uint32_t     *out_height,
    char         *err_buf,
    size_t        err_buf_len
);

/*
 * Returns zero-copy triple-buffered IOSurface metadata for the active display.
 * Allocates the IOSurface ring on demand if not yet allocated and kicks an
 * initial frame encode so attaching viewers see the current frame immediately.
 */
bool nai_pvg_get_display_info(NaiPvgHandle *h, NaiDisplayFrameInfo *out_info);

/*
 * Track attached live display viewers so the VMM skips per-frame Metal
 * encoding while headless (0 viewers attached) and immediately encodes the
 * latest guest compositor frame as soon as a viewer attaches.
 */
void nai_pvg_viewer_attach(NaiPvgHandle *h);
void nai_pvg_viewer_detach(NaiPvgHandle *h);
/*
 * Configures source-side frame encode pacing (0 = uncapped, e.g. interactive viewer;
 * >0 = minimum interval between GPU blits with trailing-frame coalescing).
 */
void nai_pvg_set_min_frame_interval_ns(NaiPvgHandle *h, uint64_t min_interval_ns);

/*
 * Dynamically updates PGDisplay.modeList so the guest negotiates a new
 * preferred resolution (e.g., after a host viewer window resize).
 */
bool nai_pvg_set_display_mode(
    NaiPvgHandle *h,
    uint32_t      width,
    uint32_t      height,
    uint32_t      refresh_hz
);

/*
 * Dynamically updates display resolution and optionally toggles HiDPI scaling.
 * `scale_mode`: 0 = keep current, 1 = 1x standard, 2 = 2x Retina HiDPI, 3 = 3x Retina.
 * When HiDPI state is unchanged, only PGDisplay.modeList is updated (flicker-free).
 * When HiDPI state changes, PGDisplay is hot-rebuilt with updated sizeInMillimeters
 * and scaleFactor.
 */
bool nai_pvg_reconfigure_display(
    NaiPvgHandle *h,
    uint32_t      width,
    uint32_t      height,
    uint32_t      refresh_hz,
    uint32_t      scale_mode,
    char         *err_buf,
    size_t        err_buf_len
);

void nai_pvg_get_stats(NaiPvgHandle *h, NaiPvgStats *out_stats);
bool nai_pvg_process_isolation_enabled(const NaiPvgHandle *h);
bool nai_pvg_remote_gpu_mappings_possible(const NaiPvgHandle *h);

#ifdef __cplusplus
}
#endif

#endif /* NAI_PVG_BRIDGE_H */
