#import "pvg_bridge.h"

#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurface.h>
#import <ImageIO/ImageIO.h>
#import <Metal/Metal.h>
#import <ParavirtualizedGraphics/ParavirtualizedGraphics.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/lock.h>
#import <stdatomic.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <time.h>
#import <unistd.h>

typedef struct PGGuestPhysicalRange_s {
    uint64_t physicalAddress;
    uint64_t physicalLength;
    void    *virtualAddress;
} PGGuestPhysicalRange_t;

@protocol NaiPGMemoryMapDescriptor <NSObject>
- (void)addRange:(PGGuestPhysicalRange_t)range;
@end

@interface PGDeviceDescriptor (NaiPrivate)
@property (readwrite, nonatomic) bool usingIOSurfaceMapper;
@property (readwrite, nonatomic) bool enableArgumentBuffers;
@property (readwrite, nonatomic) bool enableProcessIsolation;
@property (readwrite, nonatomic) bool enableProtectedContent;
@property (readwrite, nonatomic, copy, nullable) id memoryMapDescriptor;
@end

@protocol NaiPGIOSurfaceHostDeviceDescriptor <NSObject>
@property (readwrite, nonatomic, copy, nullable) id memoryMapDescriptor;
@property (readwrite, nonatomic) uint64_t mmioLength;
@property (readwrite, nonatomic, copy, nullable) bool (^raiseInterrupt)(uint32_t vector);
@end

@protocol NaiPGIOSurfaceHostDevice <NSObject>
- (instancetype)initWithDescriptor:(id)desc;
- (uint64_t)mmioReadAtOffset:(uint64_t)offset;
- (void)mmioWriteAtOffset:(uint64_t)offset value:(uint64_t)value;
- (NSData *)saveState;
- (BOOL)restoreWithSavedState:(NSData *)state error:(NSError **)error;
- (void)reset;
@end

typedef struct {
    uint64_t address;
    uint64_t length;
} NaiMTLAddressRange;

@protocol NaiMTLResourceAddressRangeArray <NSObject>
- (nullable instancetype)initWithRanges:(const NaiMTLAddressRange *)ranges count:(NSUInteger)count;
@end

@protocol NaiPGPageTableIterator <NSObject>
- (void)visitPagesInRange:(uint64_t)offset
                   length:(uint64_t)length
                  visitor:(BOOL (^)(uint64_t virtualOffset, uint32_t physPage, uint32_t writable))visitor;
@end

@protocol NaiPGMemoryMap <NSObject>
- (nullable void *)virtualAddressForPhysical:(uint64_t)phys length:(uint64_t)len;
- (BOOL)write:(uint64_t)phys length:(uint64_t)len src:(const void *)src;
@end

@protocol NaiPGDevicePrivate <NSObject>
- (nullable id<NaiPGMemoryMap>)memoryMap;
@end

@protocol NaiMTLDevicePrivate <NSObject>
- (BOOL)supportsBufferWithAddressRanges;
- (BOOL)supportsHeapWithAddressRanges;
- (BOOL)supportsResourceDetachBacking;
@end

typedef void *(*NaiPGLocalInitFn)(void *, SEL, void *, uint32_t, uint64_t, uint32_t);
static NaiPGLocalInitFn g_orig_pg_local_init = NULL;

static void *nai_pg_local_init_with_device(
    void *raw_self,
    SEL _cmd,
    void *raw_device,
    uint32_t task_root,
    uint64_t length,
    uint32_t task_id
) {
    void *res = g_orig_pg_local_init(raw_self, _cmd, raw_device, task_root, length, task_id);
    if (!res) {
        return NULL;
    }
    id task = (__bridge id)res;
    Class cls = object_getClass(task);
    id dev = (__bridge id)raw_device;
    // macOS 26.x stores `_usingMemoryMap` on PGLocalTask; macOS 27+ removed that ivar
    // and exposes the active PGMemoryMap directly on `_PGDevice.memoryMap`.
    Ivar ivUsingMap = class_getInstanceVariable(cls, "_usingMemoryMap");
    const char *mac27ZcEnv = getenv("NAI_PVG_MACOS27_ZERO_COPY");
    bool allowMac27Zc = (mac27ZcEnv != NULL && strcmp(mac27ZcEnv, "1") == 0);
    bool usingMap = ivUsingMap
        ? (*(bool *)((uint8_t *)res + ivar_getOffset(ivUsingMap)))
        : (allowMac27Zc && dev != nil && [(id<NaiPGDevicePrivate>)dev memoryMap] != nil);
    bool devIso = false;
    bool devRangeBuf = true;
    bool devSharedHeap = true;
    bool devDetach = true;
    bool devIosfcBuf = false;
    if (dev) {
        Class devCls = object_getClass(dev);
        Ivar ivIso = class_getInstanceVariable(devCls, "_enableProcessIsolation");
        if (ivIso) {
            devIso = *(bool *)((uint8_t *)raw_device + ivar_getOffset(ivIso));
        }
        // Intersect with _PGDevice capability ivars so we never force an unsupported
        // path (e.g. macOS 27 sets _supportsRangeBuffer=1, _supportsSharedMemoryHeap=1,
        // _supportsBufferWithIOSurface=1, but _supportsResourceDetachBacking=0).
        Ivar ivDevRange = class_getInstanceVariable(devCls, "_supportsRangeBuffer");
        if (ivDevRange) {
            devRangeBuf = *(bool *)((uint8_t *)raw_device + ivar_getOffset(ivDevRange));
        }
        Ivar ivDevHeap = class_getInstanceVariable(devCls, "_supportsSharedMemoryHeap");
        if (ivDevHeap) {
            devSharedHeap = *(bool *)((uint8_t *)raw_device + ivar_getOffset(ivDevHeap));
        }
        Ivar ivDevDetach = class_getInstanceVariable(devCls, "_supportsResourceDetachBacking");
        if (ivDevDetach) {
            devDetach = *(bool *)((uint8_t *)raw_device + ivar_getOffset(ivDevDetach));
        }
        Ivar ivDevIosfc = class_getInstanceVariable(devCls, "_supportsBufferWithIOSurface");
        if (ivDevIosfc) {
            devIosfcBuf = *(bool *)((uint8_t *)raw_device + ivar_getOffset(ivDevIosfc));
        }
    }
    if (usingMap && !devIso) {
        Class baseCls = class_getSuperclass(cls);
        Ivar ivMtl = baseCls ? class_getInstanceVariable(baseCls, "_mtlDevice") : NULL;
        id mtl = ivMtl ? object_getIvar(task, ivMtl) : nil;
        if (mtl) {
            id<NaiMTLDevicePrivate> pmtl = (id<NaiMTLDevicePrivate>)mtl;
            bool supBuf = devRangeBuf
                && [mtl respondsToSelector:@selector(supportsBufferWithAddressRanges)]
                && [pmtl supportsBufferWithAddressRanges];
            bool supHeap = devSharedHeap
                && [mtl respondsToSelector:@selector(supportsHeapWithAddressRanges)]
                && [pmtl supportsHeapWithAddressRanges];
            bool supDetach = devDetach
                && [mtl respondsToSelector:@selector(supportsResourceDetachBacking)]
                && [pmtl supportsResourceDetachBacking];
            Ivar ivBuf = class_getInstanceVariable(baseCls, "_supportsBufferWithAddressRanges");
            Ivar ivHeap = class_getInstanceVariable(baseCls, "_supportsHeapWithAddressRanges");
            Ivar ivDetach = class_getInstanceVariable(baseCls, "_supportsResourceDetachBacking");
            Ivar ivIosfc = class_getInstanceVariable(baseCls, "_ioSurfaceBuffersAllowed");
            if (ivBuf) {
                *(bool *)((uint8_t *)res + ivar_getOffset(ivBuf)) = supBuf;
            }
            if (ivHeap) {
                *(bool *)((uint8_t *)res + ivar_getOffset(ivHeap)) = supHeap;
            }
            if (ivDetach) {
                *(bool *)((uint8_t *)res + ivar_getOffset(ivDetach)) = supDetach;
            }
            if (ivIosfc && devIosfcBuf) {
                *(bool *)((uint8_t *)res + ivar_getOffset(ivIosfc)) = true;
            }
        }
    }
    return res;
}

static id nai_pg_local_address_ranges_for_vpage(
    id self,
    SEL _cmd,
    uint32_t vpage,
    uint64_t length,
    bool *out_read_only
) {
    (void)_cmd;
    uint64_t voff = ((uint64_t)vpage) << 14;
    Class cls = object_getClass(self);
    uint8_t *base = (uint8_t *)(__bridge void *)self;
    Ivar ivLen = class_getInstanceVariable(cls, "_length");
    Ivar ivRoot = class_getInstanceVariable(cls, "_taskRoot");
    Ivar ivDev = class_getInstanceVariable(cls, "_device");
    Ivar ivIter = class_getInstanceVariable(cls, "_pageTableIterator");
    if (!ivLen || !ivRoot || !ivDev || !ivIter) {
        return nil;
    }
    uint64_t taskLen = *(uint64_t *)(base + ivar_getOffset(ivLen));
    void *taskRoot = *(void **)(base + ivar_getOffset(ivRoot));
    if (!taskRoot || length == 0 || (length & 0x3fffULL) != 0 ||
        voff + length < voff || voff + length > taskLen) {
        return nil;
    }
    id dev = object_getIvar(self, ivDev);
    id<NaiPGMemoryMap> memMap = dev ? [(id<NaiPGDevicePrivate>)dev memoryMap] : nil;
    id<NaiPGPageTableIterator> iter = (id<NaiPGPageTableIterator>)object_getIvar(self, ivIter);
    if (!memMap || !iter) {
        return nil;
    }

    __block bool allWritable = true;
    __block bool failed = false;
    __block size_t cap = 16;
    __block size_t count = 0;
    __block NaiMTLAddressRange *ranges = (NaiMTLAddressRange *)malloc(cap * sizeof(NaiMTLAddressRange));
    if (!ranges) {
        return nil;
    }

    [iter visitPagesInRange:voff length:length visitor:^BOOL(uint64_t curVoff, uint32_t physPage, uint32_t writable) {
        (void)curVoff;
        if (!writable) {
            allWritable = false;
        }
        void *hva = [memMap virtualAddressForPhysical:(((uint64_t)physPage) << 14) length:0x4000ULL];
        if (!hva) {
            failed = true;
            return NO;
        }
        uint64_t addr = (uint64_t)(uintptr_t)hva;
        if (count > 0 && ranges[count - 1].address + ranges[count - 1].length == addr) {
            ranges[count - 1].length += 0x4000ULL;
        } else {
            if (count == cap) {
                cap *= 2;
                NaiMTLAddressRange *grown = (NaiMTLAddressRange *)realloc(ranges, cap * sizeof(NaiMTLAddressRange));
                if (!grown) {
                    failed = true;
                    return NO;
                }
                ranges = grown;
            }
            ranges[count].address = addr;
            ranges[count].length = 0x4000ULL;
            count++;
        }
        return YES;
    }];

    if (failed) {
        free(ranges);
        return nil;
    }
    if (out_read_only) {
        *out_read_only = !allWritable;
    }
    Class arrCls = objc_getClass("MTLResourceAddressRangeArray");
    id result = arrCls
        ? [(id<NaiMTLResourceAddressRangeArray>)[arrCls alloc] initWithRanges:ranges count:count]
        : nil;
    free(ranges);
    return result;
}

static void nai_pg_local_write_to_virtual_offset(
    id self,
    SEL _cmd,
    uint64_t offset,
    uint64_t length,
    const void *src
) {
    (void)_cmd;
    if (length == 0 || !src) {
        return;
    }
    Class cls = object_getClass(self);
    uint8_t *base = (uint8_t *)(__bridge void *)self;
    Ivar ivLen = class_getInstanceVariable(cls, "_length");
    Ivar ivDev = class_getInstanceVariable(cls, "_device");
    Ivar ivIter = class_getInstanceVariable(cls, "_pageTableIterator");
    if (!ivLen || !ivDev || !ivIter) {
        return;
    }
    uint64_t taskLen = *(uint64_t *)(base + ivar_getOffset(ivLen));
    if (offset + length < offset || offset + length > taskLen) {
        return;
    }
    id dev = object_getIvar(self, ivDev);
    id<NaiPGMemoryMap> memMap = dev ? [(id<NaiPGDevicePrivate>)dev memoryMap] : nil;
    id<NaiPGPageTableIterator> iter = (id<NaiPGPageTableIterator>)object_getIvar(self, ivIter);
    if (!memMap || !iter) {
        return;
    }
    uint64_t alignedStart = offset & ~0x3fffULL;
    uint64_t alignedEnd = (offset + length + 0x3fffULL) & ~0x3fffULL;
    __block uint64_t pageOff = offset & 0x3fffULL;
    __block uint64_t remaining = length;
    __block const uint8_t *srcPtr = (const uint8_t *)src;
    [iter visitPagesInRange:alignedStart length:(alignedEnd - alignedStart) visitor:^BOOL(uint64_t curVoff, uint32_t physPage, uint32_t writable) {
        (void)curVoff;
        if (!writable || remaining == 0) {
            return NO;
        }
        uint64_t avail = 0x4000ULL - pageOff;
        uint64_t chunk = remaining < avail ? remaining : avail;
        BOOL ok = [memMap write:((((uint64_t)physPage) << 14) + pageOff) length:chunk src:srcPtr];
        if (!ok) {
            return NO;
        }
        srcPtr += chunk;
        remaining -= chunk;
        pageOff = 0;
        return remaining > 0;
    }];
}

struct NaiPvgHandle {
    os_unfair_lock lock;
    NaiPvgConfig   cfg;

    id<MTLDevice>        mtl_device;
    id<MTLCommandQueue>  cmd_queue;
    dispatch_queue_t     disp_queue;

    id<NaiPGMemoryMapDescriptor> mem_map;
    id<NaiPGIOSurfaceHostDevice> iosfc;
    id<PGDevice>                 pgdev;
    id<PGDisplay>                display;

    /* Triple-buffered zero-copy IOSurface-backed BGRA8Unorm Metal texture ring. */
    os_unfair_lock  frame_lock;
    IOSurfaceRef    ring_surfaces[NAI_PVG_RING_SLOTS];
    uint32_t        ring_surface_ids[NAI_PVG_RING_SLOTS];
    id<MTLTexture>  ring_textures[NAI_PVG_RING_SLOTS];
    uint32_t        cur_width;
    uint32_t        cur_height;
    atomic_uint_fast32_t scale_factor;
    uint32_t        ring_width;
    uint32_t        ring_height;
    uint64_t        ring_epoch;
    uint32_t        active_slot;
    uint32_t        next_write_slot;
    uint64_t        frame_seq;
    uint64_t        last_frame_pts_ns;
    atomic_bool     frame_in_flight;
    atomic_bool     frame_pending;
    atomic_int      active_viewers;
    atomic_uint_fast64_t min_frame_interval_ns;
    uint64_t        last_encode_start_ns;
    dispatch_source_t paced_timer;
    atomic_bool     paced_timer_armed;

    /* Separate hardware cursor channel (glyph + show/hide). */
    os_unfair_lock  cursor_lock;
    uint64_t        cursor_seq;
    bool            cursor_visible;
    bool            cursor_has_glyph;
    bool            cursor_non_premultiplied;
    uint32_t        cursor_width;
    uint32_t        cursor_height;
    uint32_t        cursor_hot_x;
    uint32_t        cursor_hot_y;
    uint64_t        cursor_glyph_hash;
    uint8_t        *cursor_rgba;
    size_t          cursor_rgba_len;

    uint32_t             display_serial;
    atomic_uint_fast64_t gfx_irq_count;
    atomic_uint_fast64_t iosfc_irq_count;
    atomic_bool          alive;
    atomic_bool          process_isolation;
};

static atomic_uint_fast32_t g_next_display_serial = 0x4e414901U;

static uint32_t next_display_serial(void) {
    uint32_t serial = atomic_fetch_add_explicit(&g_next_display_serial, 1U, memory_order_relaxed);
    if (serial == 0U) {
        serial = atomic_fetch_add_explicit(&g_next_display_serial, 1U, memory_order_relaxed);
    }
    return serial;
}

typedef void *(*NaiPGCreateDeviceFn)(PGDeviceDescriptor *);

static id<PGDevice> create_pg_device(PGDeviceDescriptor *desc) {
    NaiPGCreateDeviceFn fn = (NaiPGCreateDeviceFn)dlsym(RTLD_DEFAULT, "PGCreateDeviceWithDescriptor");
    if (!fn) {
        fn = (NaiPGCreateDeviceFn)dlsym(RTLD_DEFAULT, "PGNewDeviceWithDescriptor");
    }
    if (!fn) {
        return nil;
    }
    void *raw = fn(desc);
    return raw ? (id<PGDevice>)CFBridgingRelease(raw) : nil;
}

static void write_err(char *buf, size_t len, NSString *msg) {
    if (!buf || len == 0) return;
    const char *utf8 = msg ? [msg UTF8String] : "unknown error";
    snprintf(buf, len, "%s", utf8 ? utf8 : "unknown error");
}

static uint32_t normalize_display_scale(uint32_t scale, bool hidpi) {
    if (scale == 0u) return hidpi ? 2u : 1u;
    if (scale > 3u) return 3u;
    return scale;
}

static void sanitize_display_dims(uint32_t *w, uint32_t *h, uint32_t scale) {
    uint32_t cw = *w;
    uint32_t ch = *h;
    if (scale >= 3u) {
        if (cw == 0) cw = 1178;
        if (ch == 0) ch = 2556;
        if (cw < 320) cw = 320;
        if (cw > 5120) cw = 5120;
        if (ch < 320) ch = 320;
        if (ch > 4096) ch = 4096;
        cw &= ~1u;
        ch &= ~1u;
    } else if (scale == 2u) {
        if (cw == 0) cw = 2560;
        if (ch == 0) ch = 1600;
        if (cw < 1280) cw = 1280;
        if (cw > 5120) cw = 5120;
        if (ch < 800) ch = 800;
        if (ch > 3200) ch = 3200;
        cw &= ~15u;
        ch &= ~1u;
    } else {
        if (cw == 0) cw = 1280;
        if (ch == 0) ch = 800;
        if (cw < 640) cw = 640;
        if (cw > 3840) cw = 3840;
        if (ch < 400) ch = 400;
        if (ch > 2400) ch = 2400;
        cw &= ~1u;
        ch &= ~1u;
    }
    *w = cw;
    *h = ch;
}

static NSArray<PGDisplayMode *> *build_mode_list(uint32_t w, uint32_t h, uint32_t hz, uint32_t scale) {
    sanitize_display_dims(&w, &h, scale);
    if (hz == 0) hz = 60;
    NSMutableArray<PGDisplayMode *> *modes = [NSMutableArray array];
    [modes addObject:[[PGDisplayMode alloc]
        initWithSizeInPixels:(PGDisplayCoord_t){(uint16_t)w, (uint16_t)h}
             refreshRateInHz:(double)hz]];
    if (scale >= 3u) {
        /* Keep primary 3x mobile/foldable mode uncluttered. */
    } else if (scale == 2u) {
        if (w != 3840 || h != 2160) {
            [modes addObject:[[PGDisplayMode alloc]
                initWithSizeInPixels:(PGDisplayCoord_t){3840, 2160}
                     refreshRateInHz:60.0]];
        }
        if (w != 2880 || h != 1800) {
            [modes addObject:[[PGDisplayMode alloc]
                initWithSizeInPixels:(PGDisplayCoord_t){2880, 1800}
                     refreshRateInHz:60.0]];
        }
        if (w != 2560 || h != 1600) {
            [modes addObject:[[PGDisplayMode alloc]
                initWithSizeInPixels:(PGDisplayCoord_t){2560, 1600}
                     refreshRateInHz:60.0]];
        }
    } else {
        if (w != 1920 || h != 1080) {
            [modes addObject:[[PGDisplayMode alloc]
                initWithSizeInPixels:(PGDisplayCoord_t){1920, 1080}
                     refreshRateInHz:60.0]];
        }
        if (w != 1440 || h != 900) {
            [modes addObject:[[PGDisplayMode alloc]
                initWithSizeInPixels:(PGDisplayCoord_t){1440, 900}
                     refreshRateInHz:60.0]];
        }
        if (w != 1280 || h != 800) {
            [modes addObject:[[PGDisplayMode alloc]
                initWithSizeInPixels:(PGDisplayCoord_t){1280, 800}
                     refreshRateInHz:60.0]];
        }
    }
    return modes;
}

static uint64_t fnv1a_cursor_hash(
    uint32_t       w,
    uint32_t       hp,
    uint32_t       hot_x,
    uint32_t       hot_y,
    bool           non_premultiplied,
    const uint8_t *rgba,
    size_t         len
) {
    uint64_t hash = 14695981039346656037ULL;
    uint32_t hdr[5] = { w, hp, hot_x, hot_y, non_premultiplied ? 1u : 0u };
    const uint8_t *hp_bytes = (const uint8_t *)hdr;
    for (size_t i = 0; i < sizeof(hdr); i++) {
        hash ^= (uint64_t)hp_bytes[i];
        hash *= 1099511628211ULL;
    }
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint64_t)rgba[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

static void notify_cursor_locked(NaiPvgHandle *h, NaiCursorCallback cb, void *ctx) {
    if (!cb) return;
    NaiCursorInfo info = {
        .seq = h->cursor_seq,
        .visible = h->cursor_visible,
        .has_glyph = h->cursor_has_glyph,
        .non_premultiplied = h->cursor_non_premultiplied,
        .width = h->cursor_width,
        .height = h->cursor_height,
        .hot_x = h->cursor_hot_x,
        .hot_y = h->cursor_hot_y,
        .glyph_hash = h->cursor_glyph_hash,
        .rgba_data = h->cursor_rgba,
        .rgba_len = h->cursor_rgba_len,
    };
    cb(ctx, &info);
}

static void publish_cursor_glyph_rgba(
    NaiPvgHandle *h,
    uint32_t      w,
    uint32_t      hp,
    uint32_t      hot_x,
    uint32_t      hot_y,
    bool          non_premult,
    uint8_t      *packed,
    size_t        total_len
) {
    uint64_t ghash = fnv1a_cursor_hash(w, hp, hot_x, hot_y, non_premult, packed, total_len);

    NaiCursorCallback cb = h->cfg.cursor_cb;
    void *ctx = h->cfg.cursor_ctx;

    os_unfair_lock_lock(&h->cursor_lock);
    if (h->cursor_has_glyph && h->cursor_glyph_hash == ghash && h->cursor_rgba_len == total_len) {
        os_unfair_lock_unlock(&h->cursor_lock);
        free(packed);
        return;
    }
    free(h->cursor_rgba);
    h->cursor_rgba = packed;
    h->cursor_rgba_len = total_len;
    h->cursor_has_glyph = true;
    h->cursor_non_premultiplied = non_premult;
    h->cursor_width = w;
    h->cursor_height = hp;
    h->cursor_hot_x = hot_x;
    h->cursor_hot_y = hot_y;
    h->cursor_glyph_hash = ghash;
    h->cursor_seq += 1;
    notify_cursor_locked(h, cb, ctx);
    os_unfair_lock_unlock(&h->cursor_lock);
}

static void handle_cursor_glyph_cgimage(
    NaiPvgHandle     *h,
    CGImageRef        glyph,
    PGDisplayCoord_t  hotSpot
) {
    if (!h || !glyph || !atomic_load_explicit(&h->alive, memory_order_acquire)) return;
    size_t pw = CGImageGetWidth(glyph);
    size_t ph = CGImageGetHeight(glyph);
    if (pw == 0 || ph == 0 || pw > 512 || ph > 512) {
        return;
    }
    uint32_t w = (uint32_t)pw;
    uint32_t hp = (uint32_t)ph;
    size_t row_bytes = (size_t)w * 4;
    size_t total_len = row_bytes * (size_t)hp;
    uint8_t *packed = (uint8_t *)calloc(1, total_len);
    if (!packed) return;

    CGColorSpaceRef cs = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    if (!cs) {
        cs = CGColorSpaceCreateDeviceRGB();
    }
    if (!cs) {
        free(packed);
        return;
    }
    CGBitmapInfo bi = (CGBitmapInfo)kCGImageAlphaPremultipliedLast | (CGBitmapInfo)kCGBitmapByteOrder32Big;
    CGContextRef ctx = CGBitmapContextCreate(packed, w, hp, 8, row_bytes, cs, bi);
    CGColorSpaceRelease(cs);
    if (!ctx) {
        free(packed);
        return;
    }
    CGContextSetBlendMode(ctx, kCGBlendModeCopy);
    CGContextDrawImage(ctx, CGRectMake(0, 0, (CGFloat)w, (CGFloat)hp), glyph);
    CGContextRelease(ctx);

    publish_cursor_glyph_rgba(
        h,
        w,
        hp,
        (uint32_t)hotSpot.x,
        (uint32_t)hotSpot.y,
        false,
        packed,
        total_len
    );
}

static void handle_cursor_glyph(
    NaiPvgHandle     *h,
    NSBitmapImageRep *glyph,
    PGDisplayCoord_t  hotSpot
) {
    if (!h || !glyph || !atomic_load_explicit(&h->alive, memory_order_acquire)) return;
    NSInteger pw = glyph.pixelsWide;
    NSInteger ph = glyph.pixelsHigh;
    NSInteger bpp = glyph.bitsPerPixel;
    NSInteger bpr = glyph.bytesPerRow;
    const uint8_t *src = glyph.bitmapData;
    if (!src || pw <= 0 || ph <= 0 || pw > 512 || ph > 512 || bpp != 32) {
        return;
    }
    uint32_t w = (uint32_t)pw;
    uint32_t hp = (uint32_t)ph;
    size_t row_bytes = (size_t)w * 4;
    if ((size_t)bpr < row_bytes) {
        return;
    }
    size_t total_len = row_bytes * (size_t)hp;
    uint8_t *packed = (uint8_t *)malloc(total_len);
    if (!packed) return;
    for (uint32_t y = 0; y < hp; y++) {
        memcpy(packed + (size_t)y * row_bytes, src + (size_t)y * (size_t)bpr, row_bytes);
    }

    bool non_premult = (glyph.bitmapFormat & NSBitmapFormatAlphaNonpremultiplied) != 0;
    publish_cursor_glyph_rgba(
        h,
        w,
        hp,
        (uint32_t)hotSpot.x,
        (uint32_t)hotSpot.y,
        non_premult,
        packed,
        total_len
    );
}

static void handle_cursor_show(NaiPvgHandle *h, BOOL show) {
    if (!h || !atomic_load_explicit(&h->alive, memory_order_acquire)) return;
    bool vis = show ? true : false;
    NaiCursorCallback cb = h->cfg.cursor_cb;
    void *ctx = h->cfg.cursor_ctx;

    os_unfair_lock_lock(&h->cursor_lock);
    if (h->cursor_visible == vis) {
        os_unfair_lock_unlock(&h->cursor_lock);
        return;
    }
    h->cursor_visible = vis;
    h->cursor_seq += 1;
    notify_cursor_locked(h, cb, ctx);
    os_unfair_lock_unlock(&h->cursor_lock);
}

static void detach_ring_locked(NaiPvgHandle *h, IOSurfaceRef out_surfaces[NAI_PVG_RING_SLOTS]) {
    bool had_any = false;
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        h->ring_textures[i] = nil;
        out_surfaces[i] = h->ring_surfaces[i];
        if (h->ring_surfaces[i]) {
            had_any = true;
            h->ring_surfaces[i] = NULL;
        }
        h->ring_surface_ids[i] = 0;
    }
    h->ring_width = 0;
    h->ring_height = 0;
    if (had_any) {
        /* Advance epoch so any in-flight Metal completion handler from before detach is ignored. */
        h->ring_epoch += 1;
    }
}

static void release_ring_locked(NaiPvgHandle *h) {
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        h->ring_textures[i] = nil;
        if (h->ring_surfaces[i]) {
            CFRelease(h->ring_surfaces[i]);
            h->ring_surfaces[i] = NULL;
        }
        h->ring_surface_ids[i] = 0;
    }
    h->ring_width = 0;
    h->ring_height = 0;
}

static void retire_surfaces_delayed(IOSurfaceRef old_surfaces[NAI_PVG_RING_SLOTS]) {
    NSMutableArray *batch = [NSMutableArray arrayWithCapacity:NAI_PVG_RING_SLOTS];
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        if (old_surfaces[i]) {
            [batch addObject:CFBridgingRelease(old_surfaces[i])];
            old_surfaces[i] = NULL;
        }
    }
    if (batch.count == 0) return;
    /*
     * Keep retired IOSurfaces alive for 2 seconds with zero reference to `h`
     * so the kernel cannot recycle their global IOSurfaceIDs while detached
     * viewers are still processing in-flight frames from the previous epoch.
     */
    NSArray *keep = [batch copy];
    dispatch_after(
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
        dispatch_get_global_queue(QOS_CLASS_UTILITY, 0),
        ^{
            (void)keep;
        }
    );
}

static bool ensure_ring_locked(NaiPvgHandle *h, uint32_t w, uint32_t hp, MTLTextureUsage min_usage) {
    if (w == 0 || hp == 0) return false;
    if (h->ring_width == w && h->ring_height == hp && h->ring_textures[0] != nil) {
        return true;
    }

    size_t bpr = (((size_t)w * 4) + 63) & ~(size_t)63;
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(w),
        (id)kIOSurfaceHeight: @(hp),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfaceBytesPerRow: @(bpr),
        (id)kIOSurfacePixelFormat: @(kCVPixelFormatType_32BGRA),
        (id)kIOSurfaceIsGlobal: @YES,
    };

    MTLTextureDescriptor *td = [MTLTextureDescriptor
        texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                     width:w
                                    height:hp
                                 mipmapped:NO];
    td.storageMode = MTLStorageModeShared;
    td.usage = min_usage | MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;

    /*
     * Allocate the new ring BEFORE retiring the old ring so the kernel assigns
     * strictly disjoint IOSurfaceIDs that can never collide with the previous epoch.
     */
    IOSurfaceRef new_surfaces[NAI_PVG_RING_SLOTS] = { NULL };
    uint32_t     new_ids[NAI_PVG_RING_SLOTS] = { 0 };
    id<MTLTexture> new_textures[NAI_PVG_RING_SLOTS] = { nil };

    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
        if (!surf) {
            for (int j = 0; j < i; j++) {
                new_textures[j] = nil;
                CFRelease(new_surfaces[j]);
            }
            return false;
        }
        id<MTLTexture> tex = [h->mtl_device newTextureWithDescriptor:td iosurface:surf plane:0];
        if (!tex) {
            CFRelease(surf);
            for (int j = 0; j < i; j++) {
                new_textures[j] = nil;
                CFRelease(new_surfaces[j]);
            }
            return false;
        }
        new_surfaces[i] = surf;
        new_ids[i] = IOSurfaceGetID(surf);
        new_textures[i] = tex;
    }

    IOSurfaceRef old_surfaces[NAI_PVG_RING_SLOTS] = { NULL };
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        old_surfaces[i] = h->ring_surfaces[i];
        h->ring_surfaces[i] = new_surfaces[i];
        h->ring_surface_ids[i] = new_ids[i];
        h->ring_textures[i] = new_textures[i];
    }

    h->ring_width = w;
    h->ring_height = hp;
    h->ring_epoch += 1;
    h->active_slot = 0;
    h->next_write_slot = 0;

    retire_surfaces_delayed(old_surfaces);
    return true;
}

static void fill_frame_info_locked(NaiPvgHandle *h, NaiDisplayFrameInfo *out) {
    out->width = h->ring_width ? h->ring_width : h->cur_width;
    out->height = h->ring_height ? h->ring_height : h->cur_height;
    out->epoch = h->ring_epoch;
    out->frame_seq = h->frame_seq;
    out->pts_ns = h->last_frame_pts_ns;
    out->active_slot = h->active_slot;
    for (int i = 0; i < NAI_PVG_RING_SLOTS; i++) {
        out->surface_ids[i] = h->ring_surface_ids[i];
    }
    uint32_t sf = (uint32_t)atomic_load_explicit(&h->scale_factor, memory_order_acquire);
    out->scale_factor = sf ? sf : 1u;
}

static void encode_latest_frame_async(NaiPvgHandle *h, bool force) {
    if (!atomic_load_explicit(&h->alive, memory_order_acquire)) return;
    if (atomic_load_explicit(&h->active_viewers, memory_order_acquire) <= 0) {
        return;
    }
    if (!force) {
        uint64_t min_iv = atomic_load_explicit(&h->min_frame_interval_ns, memory_order_acquire);
        if (min_iv > 0 && h->last_encode_start_ns != 0) {
            uint64_t now_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
            uint64_t next_ns = h->last_encode_start_ns + min_iv;
            if (now_ns < next_ns) {
                uint64_t delay_ns = next_ns - now_ns;
                if (h->paced_timer &&
                    !atomic_exchange_explicit(&h->paced_timer_armed, true, memory_order_acq_rel)) {
                    dispatch_source_set_timer(
                        h->paced_timer,
                        dispatch_time(DISPATCH_TIME_NOW, (int64_t)delay_ns),
                        DISPATCH_TIME_FOREVER,
                        1000000ULL
                    );
                }
                return;
            }
        }
    }
    bool expected = false;
    if (!atomic_compare_exchange_strong(&h->frame_in_flight, &expected, true)) {
        atomic_store_explicit(&h->frame_pending, true, memory_order_release);
        return;
    }

    os_unfair_lock_lock(&h->lock);
    id<PGDisplay> disp = h->display;
    os_unfair_lock_unlock(&h->lock);
    if (!disp) {
        atomic_store_explicit(&h->frame_in_flight, false, memory_order_release);
        return;
    }

    os_unfair_lock_lock(&h->frame_lock);
    if (atomic_load_explicit(&h->active_viewers, memory_order_acquire) <= 0) {
        os_unfair_lock_unlock(&h->frame_lock);
        atomic_store_explicit(&h->frame_in_flight, false, memory_order_release);
        return;
    }
    uint32_t w = h->cur_width;
    uint32_t hp = h->cur_height;
    if (!ensure_ring_locked(h, w, hp, disp.minimumTextureUsage)) {
        os_unfair_lock_unlock(&h->frame_lock);
        atomic_store_explicit(&h->frame_in_flight, false, memory_order_release);
        return;
    }
    uint32_t slot = h->next_write_slot % NAI_PVG_RING_SLOTS;
    h->next_write_slot = (slot + 1) % NAI_PVG_RING_SLOTS;
    uint64_t encode_epoch = h->ring_epoch;
    id<MTLTexture> tex = h->ring_textures[slot];
    os_unfair_lock_unlock(&h->frame_lock);

    if (!tex) {
        atomic_store_explicit(&h->frame_in_flight, false, memory_order_release);
        return;
    }

    id<MTLCommandBuffer> cb = [h->cmd_queue commandBuffer];
    if (!cb) {
        atomic_store_explicit(&h->frame_in_flight, false, memory_order_release);
        return;
    }
    MTLRegion region = MTLRegionMake2D(0, 0, w, hp);
    bool ok = [disp encodeCurrentFrameToCommandBuffer:cb texture:tex region:region];
    if (!ok) {
        atomic_store_explicit(&h->frame_in_flight, false, memory_order_release);
        return;
    }

    h->last_encode_start_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);

    NaiFrameCallback frame_cb = h->cfg.frame_cb;
    void *frame_ctx = h->cfg.frame_ctx;
    [cb addCompletedHandler:^(__unused id<MTLCommandBuffer> done) {
        NaiDisplayFrameInfo info;
        bool notify = false;
        if (atomic_load_explicit(&h->alive, memory_order_acquire)) {
            os_unfair_lock_lock(&h->frame_lock);
            if (h->ring_epoch == encode_epoch) {
                uint64_t now_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
                if (now_ns <= h->last_frame_pts_ns) {
                    now_ns = h->last_frame_pts_ns + 1;
                }
                h->last_frame_pts_ns = now_ns;
                h->active_slot = slot;
                h->frame_seq += 1;
                fill_frame_info_locked(h, &info);
                notify = true;
            }
            os_unfair_lock_unlock(&h->frame_lock);
        }
        atomic_store_explicit(&h->frame_in_flight, false, memory_order_release);
        if (notify && frame_cb) {
            frame_cb(frame_ctx, &info);
        }
        if (atomic_exchange_explicit(&h->frame_pending, false, memory_order_acq_rel)) {
            dispatch_async(h->disp_queue, ^{
                encode_latest_frame_async(h, false);
            });
        }
    }];
    [cb commit];
}

static id<PGDisplay> create_pg_display_for_device(
    NaiPvgHandle *h,
    id<PGDevice>  pgdev,
    uint32_t      width,
    uint32_t      height,
    uint32_t      refresh_hz,
    uint32_t      scale,
    bool          restoring,
    char         *err_buf,
    size_t        err_buf_len
) {
    scale = normalize_display_scale(scale, false);
    sanitize_display_dims(&width, &height, scale);
    if (refresh_hz == 0) refresh_hz = 60;

    PGDisplayDescriptor *dd = [[PGDisplayDescriptor alloc] init];
    dd.name = @"Nai Paravirtualized Display";
    if (scale >= 2u) {
        /* Report ~460 PPI for 3x mobile Retina or ~227 PPI for 2x Mac Retina. */
        const double kRetinaPpi = (scale >= 3u) ? 460.0 : 227.0;
        double mm_w = ((double)width / kRetinaPpi) * 25.4;
        double mm_h = ((double)height / kRetinaPpi) * 25.4;
        dd.sizeInMillimeters = NSMakeSize(mm_w, mm_h);
        SEL setScaleSel = @selector(setScaleFactor:);
        if ([dd respondsToSelector:setScaleSel]) {
            ((void (*)(id, SEL, uint8_t))objc_msgSend)(dd, setScaleSel, (uint8_t)scale);
        }
    } else {
        dd.sizeInMillimeters = NSMakeSize(400.0, 250.0);
        SEL setScaleSel = @selector(setScaleFactor:);
        if ([dd respondsToSelector:setScaleSel]) {
            ((void (*)(id, SEL, uint8_t))objc_msgSend)(dd, setScaleSel, (uint8_t)1);
        }
    }
    dd.queue = h->disp_queue;
    dd.modeChangeHandler = ^(PGDisplayCoord_t sizeInPixels, __unused OSType pixelFormat) {
        if (sizeInPixels.x == 0 || sizeInPixels.y == 0) {
            return;
        }
        os_unfair_lock_lock(&h->frame_lock);
        /*
         * Only record the new target dimensions here — do NOT release the
         * existing IOSurface ring until ensure_ring_locked allocates the new
         * ring and retires the old surfaces with a grace delay.
         */
        h->cur_width = sizeInPixels.x;
        h->cur_height = sizeInPixels.y;
        os_unfair_lock_unlock(&h->frame_lock);
    };
    dd.newFrameEventHandler = ^{
        encode_latest_frame_async(h, false);
    };
    /*
     * Bind the separate hardware cursor channel so macOS renders cursor glyphs
     * out-of-band (native host NSCursor at 120Hz) instead of pre-compositing
     * them into the framebuffer or triggering cursor-layer mode swaps.
     *
     * On macOS 27+, Apple obsoleted legacy NSBitmapImageRep cursorGlyphHandler
     * (removed from _PGDisplay) and only delivers cursor glyphs through
     * cursorGlyphHandler2 (CGImageRef, PGDisplayCoord_t). On macOS 15–26, keep
     * using the proven public cursorGlyphHandler path for zero behavior change,
     * falling back to cursorGlyphHandler2 only if the legacy selector is absent.
     */
    NSOperatingSystemVersion osVer = [[NSProcessInfo processInfo] operatingSystemVersion];
    SEL setGlyph2Sel = @selector(setCursorGlyphHandler2:);
    SEL setGlyphSel  = @selector(setCursorGlyphHandler:);
    bool prefer_glyph2 = (osVer.majorVersion >= 27);
    if (prefer_glyph2 && [dd respondsToSelector:setGlyph2Sel]) {
        typedef void (^NaiCursorGlyphBlock2)(CGImageRef _Nonnull glyph, PGDisplayCoord_t hotSpot);
        NaiCursorGlyphBlock2 glyphBlock2 = ^(CGImageRef glyph, PGDisplayCoord_t hotSpot) {
            handle_cursor_glyph_cgimage(h, glyph, hotSpot);
        };
        ((void (*)(id, SEL, NaiCursorGlyphBlock2))objc_msgSend)(dd, setGlyph2Sel, glyphBlock2);
    } else if ([dd respondsToSelector:setGlyphSel]) {
        typedef void (^NaiCursorGlyphBlock)(NSBitmapImageRep * _Nonnull glyph, PGDisplayCoord_t hotSpot);
        NaiCursorGlyphBlock glyphBlock = ^(NSBitmapImageRep *glyph, PGDisplayCoord_t hotSpot) {
            handle_cursor_glyph(h, glyph, hotSpot);
        };
        ((void (*)(id, SEL, NaiCursorGlyphBlock))objc_msgSend)(dd, setGlyphSel, glyphBlock);
    } else if ([dd respondsToSelector:setGlyph2Sel]) {
        typedef void (^NaiCursorGlyphBlock2)(CGImageRef _Nonnull glyph, PGDisplayCoord_t hotSpot);
        NaiCursorGlyphBlock2 glyphBlock2 = ^(CGImageRef glyph, PGDisplayCoord_t hotSpot) {
            handle_cursor_glyph_cgimage(h, glyph, hotSpot);
        };
        ((void (*)(id, SEL, NaiCursorGlyphBlock2))objc_msgSend)(dd, setGlyph2Sel, glyphBlock2);
    }
    dd.cursorShowHandler = ^(BOOL show) {
        handle_cursor_show(h, show);
    };
    dd.cursorMoveHandler = ^{
        /* Absolute pointer viewers track the host NSCursor directly at zero latency. */
    };

    uint32_t serial = h->display_serial ? h->display_serial : 0x4e414901U;
    id<PGDisplay> disp = [pgdev newDisplayWithDescriptor:dd port:0 serialNum:serial];
    if (!disp && restoring) {
        /* Wait briefly for the suspended PGDisplay's internal queue to finish dealloc -> releaseSerialNum:. */
        for (int attempt = 0; attempt < 50 && !disp; attempt++) {
            usleep(1000);
            disp = [pgdev newDisplayWithDescriptor:dd port:0 serialNum:serial];
        }
        if (!disp) {
            uint32_t prev_serial = serial;
            serial = next_display_serial();
            h->display_serial = serial;
            fprintf(stderr, "nai-gpu: PGDisplay serial 0x%08x still reserved after 50 ms; falling back to 0x%08x\n",
                    prev_serial, serial);
            disp = [pgdev newDisplayWithDescriptor:dd port:0 serialNum:serial];
        }
    }
    if (!disp) {
        write_err(err_buf, err_buf_len, @"newDisplayWithDescriptor returned nil");
        return nil;
    }

    NSArray<PGDisplayMode *> *modes = build_mode_list(width, height, refresh_hz, scale);
    disp.modeList = modes;
    return disp;
}

static bool build_devices_locked(
    NaiPvgHandle *h,
    NSData *restore_pg_data,
    NSData *restore_iosfc_data,
    char *err_buf,
    size_t err_buf_len
) {
    Class memMapCls = NSClassFromString(@"PGMemoryMapDescriptor");
    Class iosfcDescCls = NSClassFromString(@"PGIOSurfaceHostDeviceDescriptor");
    Class iosfcCls = NSClassFromString(@"PGIOSurfaceHostDevice");
    if (!memMapCls || !iosfcDescCls || !iosfcCls) {
        write_err(err_buf, err_buf_len, @"ParavirtualizedGraphics private ARM64 classes missing");
        return false;
    }

    id<NaiPGMemoryMapDescriptor> memMap = [[memMapCls alloc] init];
    PGGuestPhysicalRange_t range = {
        .physicalAddress = h->cfg.ram_gpa,
        .physicalLength  = h->cfg.ram_len,
        .virtualAddress  = h->cfg.ram_hva,
    };
    [memMap addRange:range];

    NaiIrqCallback iosfc_cb = h->cfg.iosfc_irq_cb;
    NaiIrqCallback gfx_cb   = h->cfg.gfx_irq_cb;
    void *irq_ctx           = h->cfg.irq_ctx;

    id<NaiPGIOSurfaceHostDeviceDescriptor> iosfcDesc = [[iosfcDescCls alloc] init];
    iosfcDesc.memoryMapDescriptor = memMap;
    iosfcDesc.mmioLength = h->cfg.iosfc_mmio_len ? h->cfg.iosfc_mmio_len : 0x10000;
    iosfcDesc.raiseInterrupt = ^bool(uint32_t vector) {
        atomic_fetch_add(&h->iosfc_irq_count, 1);
        if (iosfc_cb && atomic_load_explicit(&h->alive, memory_order_acquire)) {
            iosfc_cb(irq_ctx, vector);
        }
        return true;
    };

    id<NaiPGIOSurfaceHostDevice> iosfc = [[iosfcCls alloc] initWithDescriptor:iosfcDesc];
    if (!iosfc) {
        write_err(err_buf, err_buf_len, @"PGIOSurfaceHostDevice initWithDescriptor returned nil");
        return false;
    }
    if (restore_iosfc_data && restore_iosfc_data.length > 0) {
        NSError *err = nil;
        if (![iosfc restoreWithSavedState:restore_iosfc_data error:&err]) {
            write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"PGIOSurfaceHostDevice restore failed: %@", err]);
            return false;
        }
    }

    PGDeviceDescriptor *devDesc = [[PGDeviceDescriptor alloc] init];
    devDesc.device = h->mtl_device;
    devDesc.mmioLength = h->cfg.gfx_mmio_len ? h->cfg.gfx_mmio_len : 0x10000;
    devDesc.usingIOSurfaceMapper = YES;
    if ([devDesc respondsToSelector:@selector(setEnableArgumentBuffers:)]) {
        devDesc.enableArgumentBuffers = YES;
    }

    devDesc.memoryMapDescriptor = memMap;
    // Default to in-process enableProcessIsolation=NO with the PGLocalTask Detach
    // upgrade below (PGDetachBufferResource + PGDetachHeapResource via
    // MTLResourceAddressRangeArray), eliminating ParavirtualizedGraphicsGPUTask XPC
    // workers and xpc_shmem shadow-object pinning while keeping guest Metal/RenderBox
    // heaps crash-free on macOS 26.5. Set NAI_PVG_PROCESS_ISOLATION=1 to restore XPC
    // process isolation.
    const char *iso = getenv("NAI_PVG_PROCESS_ISOLATION");
    bool use_process_isolation = (iso && strcmp(iso, "1") == 0);
    bool applied_isolation = false;
    if ([devDesc respondsToSelector:@selector(setEnableProcessIsolation:)]) {
        devDesc.enableProcessIsolation = use_process_isolation ? YES : NO;
        applied_isolation = use_process_isolation;
    }
    atomic_store_explicit(&h->process_isolation, applied_isolation, memory_order_release);
    devDesc.displayPortCount = 1;
    devDesc.raiseInterrupt = ^(uint32_t vector) {
        atomic_fetch_add(&h->gfx_irq_count, 1);
        if (gfx_cb && atomic_load_explicit(&h->alive, memory_order_acquire)) {
            gfx_cb(irq_ctx, vector);
        }
    };

    id<PGDevice> pgdev = create_pg_device(devDesc);
    if (!pgdev) {
        write_err(err_buf, err_buf_len, @"PGCreateDeviceWithDescriptor returned nil");
        return false;
    }

    if (!use_process_isolation) {
        // Upgrade Apple's legacy in-process PGLocalTask on macOS 26.5 to match
        // production ParavirtualizedGraphicsGPUTask (PGDetachBufferResource +
        // PGDetachHeapResource + MTLResourceAddressRangeArray) while keeping PVG
        // 100% in-process (0 XPC workers, 0 xpc_shmem shadow pinning).
        static dispatch_once_t patchOnce;
        dispatch_once(&patchOnce, ^{
            Class localTaskCls = objc_getClass("PGLocalTask");
            Class baseTaskCls = localTaskCls ? class_getSuperclass(localTaskCls) : Nil;
            SEL writableSel = sel_registerName("writableCursorFromVirtualOffset:length:");
            SEL internalSel = sel_registerName("cursorFromVirtualOffsetInternal:length:needWritable:");
            SEL addrRangesSel = sel_registerName("addressRangesForVirtualPage:length:readOnly:");
            SEL writeVirtSel = sel_registerName("writeToVirtualOffset:length:src:");
            SEL initSel = sel_registerName("initWithDevice:taskRoot:length:taskID:");
            if (localTaskCls && baseTaskCls) {
                Method mBase = class_getInstanceMethod(baseTaskCls, writableSel);
                Method mLocal = class_getInstanceMethod(localTaskCls, writableSel);
                Method mInternal = class_getInstanceMethod(localTaskCls, internalSel);
                if (mInternal && mLocal == mBase) {
                    class_addMethod(
                        localTaskCls,
                        writableSel,
                        method_getImplementation(mInternal),
                        mBase ? method_getTypeEncoding(mBase) : method_getTypeEncoding(mInternal)
                    );
                }
                Method mAddrBase = class_getInstanceMethod(baseTaskCls, addrRangesSel);
                Method mAddrLocal = class_getInstanceMethod(localTaskCls, addrRangesSel);
                if (mAddrBase && mAddrLocal == mAddrBase) {
                    class_addMethod(
                        localTaskCls,
                        addrRangesSel,
                        (IMP)nai_pg_local_address_ranges_for_vpage,
                        method_getTypeEncoding(mAddrBase)
                    );
                }
                Method mWriteBase = class_getInstanceMethod(baseTaskCls, writeVirtSel);
                Method mWriteLocal = class_getInstanceMethod(localTaskCls, writeVirtSel);
                if (mWriteBase && mWriteLocal == mWriteBase) {
                    class_addMethod(
                        localTaskCls,
                        writeVirtSel,
                        (IMP)nai_pg_local_write_to_virtual_offset,
                        method_getTypeEncoding(mWriteBase)
                    );
                }
                Method mInit = class_getInstanceMethod(localTaskCls, initSel);
                if (mInit) {
                    g_orig_pg_local_init = (NaiPGLocalInitFn)method_getImplementation(mInit);
                    method_setImplementation(mInit, (IMP)nai_pg_local_init_with_device);
                }
            }
        });
        Class pgCls = object_getClass(pgdev);
        const char *disableIvars[2] = {
            "_supportsLargeUserTasks",
            "_supportsLargeKernelTasks",
        };
        for (size_t i = 0; i < 2; i++) {
            Ivar iv = class_getInstanceVariable(pgCls, disableIvars[i]);
            if (iv) {
                *(bool *)((uint8_t *)(__bridge void *)pgdev + ivar_getOffset(iv)) = false;
            }
        }
    }

    bool restoring = (restore_pg_data && restore_pg_data.length > 0);
    if (restoring) {
        NSError *err = nil;
        if (![pgdev willResumeWithSuspendState:restore_pg_data error:&err]) {
            [pgdev stop];
            write_err(err_buf, err_buf_len,
                [NSString stringWithFormat:@"PGDevice willResumeWithSuspendState failed: %@", err]);
            return false;
        }
    }

    id<PGDisplay> disp = nil;
    if (h->cfg.display_enabled) {
        disp = create_pg_display_for_device(
            h,
            pgdev,
            h->cfg.display_width,
            h->cfg.display_height,
            h->cfg.display_refresh_hz,
            normalize_display_scale(h->cfg.display_scale, h->cfg.display_hidpi),
            restoring,
            err_buf,
            err_buf_len
        );
        if (!disp) {
            [pgdev stop];
            return false;
        }
    }

    if (restoring) {
        [pgdev didResume];
    }

    h->mem_map = memMap;
    h->iosfc   = iosfc;
    h->pgdev   = pgdev;
    h->display = disp;
    return true;
}

NaiPvgHandle *nai_pvg_create(const NaiPvgConfig *cfg, char *err_buf, size_t err_buf_len) {
    @autoreleasepool {
        if (!cfg || !cfg->ram_hva || cfg->ram_len == 0) {
            write_err(err_buf, err_buf_len, @"invalid NaiPvgConfig");
            return NULL;
        }
        id<MTLDevice> mtl = MTLCreateSystemDefaultDevice();
        if (!mtl) {
            write_err(err_buf, err_buf_len, @"MTLCreateSystemDefaultDevice returned nil");
            return NULL;
        }
        id<MTLCommandQueue> cq = [mtl newCommandQueue];
        if (!cq) {
            write_err(err_buf, err_buf_len, @"newCommandQueue returned nil");
            return NULL;
        }

        NaiPvgHandle *h = (NaiPvgHandle *)calloc(1, sizeof(NaiPvgHandle));
        if (!h) {
            write_err(err_buf, err_buf_len, @"out of memory");
            return NULL;
        }
        h->lock = OS_UNFAIR_LOCK_INIT;
        h->frame_lock = OS_UNFAIR_LOCK_INIT;
        h->cursor_lock = OS_UNFAIR_LOCK_INIT;
        h->cursor_visible = true;
        h->cfg = *cfg;
        h->mtl_device = mtl;
        h->cmd_queue = cq;
        h->disp_queue = dispatch_queue_create("nai.pvg.display", DISPATCH_QUEUE_SERIAL);
        h->display_serial = next_display_serial();
        uint32_t init_scale = normalize_display_scale(cfg->display_scale, cfg->display_hidpi);
        uint32_t init_w = cfg->display_width;
        uint32_t init_h = cfg->display_height;
        if (cfg->display_enabled) sanitize_display_dims(&init_w, &init_h, init_scale);
        h->cfg.display_scale = init_scale;
        h->cfg.display_hidpi = (init_scale >= 2u);
        h->cfg.display_width = init_w;
        h->cfg.display_height = init_h;
        h->cur_width = init_w;
        h->cur_height = init_h;
        atomic_init(&h->scale_factor, init_scale);
        atomic_init(&h->frame_in_flight, false);
        atomic_init(&h->frame_pending, false);
        atomic_init(&h->active_viewers, 0);
        atomic_init(&h->min_frame_interval_ns, 0);
        atomic_init(&h->paced_timer_armed, false);
        atomic_init(&h->gfx_irq_count, 0);
        atomic_init(&h->iosfc_irq_count, 0);
        atomic_init(&h->alive, true);

        h->paced_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, h->disp_queue);
        if (h->paced_timer) {
            dispatch_source_set_event_handler(h->paced_timer, ^{
                atomic_store_explicit(&h->paced_timer_armed, false, memory_order_release);
                if (atomic_load_explicit(&h->alive, memory_order_acquire)) {
                    encode_latest_frame_async(h, false);
                }
            });
            dispatch_source_set_timer(h->paced_timer, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
            dispatch_resume(h->paced_timer);
        }

        NSData *pgData = (cfg->restore_pg_state && cfg->restore_pg_state_len > 0)
            ? [NSData dataWithBytes:cfg->restore_pg_state length:cfg->restore_pg_state_len]
            : nil;
        NSData *iosfcData = (cfg->restore_iosfc_state && cfg->restore_iosfc_state_len > 0)
            ? [NSData dataWithBytes:cfg->restore_iosfc_state length:cfg->restore_iosfc_state_len]
            : nil;

        os_unfair_lock_lock(&h->lock);
        bool ok = build_devices_locked(h, pgData, iosfcData, err_buf, err_buf_len);
        id<PGDisplay> disp = h->display;
        os_unfair_lock_unlock(&h->lock);

        if (!ok) {
            atomic_store(&h->alive, false);
            if (h->paced_timer) {
                dispatch_source_cancel(h->paced_timer);
                dispatch_sync(h->disp_queue, ^{});
                h->paced_timer = nil;
            }
            h->mtl_device = nil;
            h->cmd_queue = nil;
            h->disp_queue = nil;
            free(h);
            return NULL;
        }

        /*
         * Defer allocating the 3-slot global IOSurface export ring until an external viewer
         * or recorder actually attaches (`nai_pvg_viewer_attach`), saving ~12 MB (1280x800)
         * to ~48 MB (2560x1600 HiDPI) per headless/unviewed GUI VM.
         */
        (void)disp;
        return h;
    }
}

void nai_pvg_destroy(NaiPvgHandle *h) {
    if (!h) return;
    @autoreleasepool {
        atomic_store_explicit(&h->alive, false, memory_order_release);
        os_unfair_lock_lock(&h->lock);
        id<PGDevice> pgdev = h->pgdev;
        h->display = nil;
        h->pgdev   = nil;
        h->iosfc   = nil;
        h->mem_map = nil;
        os_unfair_lock_unlock(&h->lock);

        if (pgdev) {
            [pgdev stop];
        }
        if (h->paced_timer) {
            dispatch_source_cancel(h->paced_timer);
        }
        dispatch_sync(h->disp_queue, ^{});
        h->paced_timer = nil;

        os_unfair_lock_lock(&h->frame_lock);
        release_ring_locked(h);
        os_unfair_lock_unlock(&h->frame_lock);

        os_unfair_lock_lock(&h->cursor_lock);
        free(h->cursor_rgba);
        h->cursor_rgba = NULL;
        h->cursor_rgba_len = 0;
        os_unfair_lock_unlock(&h->cursor_lock);

        h->cmd_queue  = nil;
        h->mtl_device = nil;
        h->disp_queue = nil;
        free(h);
    }
}

uint32_t nai_pvg_gfx_read(NaiPvgHandle *h, uint64_t offset) {
    if (!h) return 0;
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDevice> pgdev = h->pgdev;
        os_unfair_lock_unlock(&h->lock);
        if (!pgdev) return 0;
        return [pgdev mmioReadAtOffset:(size_t)offset];
    }
}

void nai_pvg_gfx_write(NaiPvgHandle *h, uint64_t offset, uint32_t value) {
    if (!h) return;
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDevice> pgdev = h->pgdev;
        os_unfair_lock_unlock(&h->lock);
        if (!pgdev) return;
        [pgdev mmioWriteAtOffset:(size_t)offset value:value];
    }
}

uint64_t nai_pvg_iosfc_read(NaiPvgHandle *h, uint64_t offset) {
    if (!h) return 0;
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<NaiPGIOSurfaceHostDevice> iosfc = h->iosfc;
        os_unfair_lock_unlock(&h->lock);
        if (!iosfc) return 0;
        return [iosfc mmioReadAtOffset:offset];
    }
}

void nai_pvg_iosfc_write(NaiPvgHandle *h, uint64_t offset, uint64_t value) {
    if (!h) return;
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<NaiPGIOSurfaceHostDevice> iosfc = h->iosfc;
        os_unfair_lock_unlock(&h->lock);
        if (!iosfc) return;
        [iosfc mmioWriteAtOffset:offset value:value];
    }
}

void nai_pvg_pause(NaiPvgHandle *h) {
    if (!h) return;
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDevice> pgdev = h->pgdev;
        os_unfair_lock_unlock(&h->lock);
        if (pgdev) {
            [pgdev pause];
        }
    }
}

void nai_pvg_unpause(NaiPvgHandle *h) {
    if (!h) return;
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDevice> pgdev = h->pgdev;
        os_unfair_lock_unlock(&h->lock);
        if (pgdev) {
            [pgdev unpause];
        }
    }
}

bool nai_pvg_suspend_and_save(
    NaiPvgHandle *h,
    bool          recreate_for_live_resume,
    uint8_t     **out_pg_buf,
    size_t       *out_pg_len,
    uint8_t     **out_iosfc_buf,
    size_t       *out_iosfc_len,
    char         *err_buf,
    size_t        err_buf_len
) {
    if (!h || !out_pg_buf || !out_pg_len || !out_iosfc_buf || !out_iosfc_len) {
        write_err(err_buf, err_buf_len, @"null argument to nai_pvg_suspend_and_save");
        return false;
    }
    *out_pg_buf = NULL;
    *out_pg_len = 0;
    *out_iosfc_buf = NULL;
    *out_iosfc_len = 0;

    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDisplay> disp = h->display;
        id<PGDevice> pgdev = h->pgdev;
        id<NaiPGIOSurfaceHostDevice> iosfc = h->iosfc;
        if (!pgdev || !iosfc) {
            os_unfair_lock_unlock(&h->lock);
            write_err(err_buf, err_buf_len, @"GPU device already stopped");
            return false;
        }
        h->display = nil;
        h->pgdev   = nil;
        h->iosfc   = nil;
        h->mem_map = nil;
        os_unfair_lock_unlock(&h->lock);

        /* Drain any queued frame-encode work and disarm pacing timer so no stale PGDisplay ref survives suspend. */
        dispatch_sync(h->disp_queue, ^{
            if (h->paced_timer &&
                atomic_exchange_explicit(&h->paced_timer_armed, false, memory_order_acq_rel)) {
                dispatch_source_set_timer(h->paced_timer, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
            }
        });

        NSData *pgState = nil;
        NSData *iosfcState = nil;
        @autoreleasepool {
            [pgdev willSuspend];
            pgState = [pgdev finishSuspend];
            iosfcState = [iosfc saveState];
            disp  = nil;
            pgdev = nil;
            iosfc = nil;
        }

        if (!pgState || !iosfcState) {
            write_err(err_buf, err_buf_len, @"finishSuspend or saveState returned nil");
            return false;
        }

        uint8_t *pg_copy = (uint8_t *)malloc(pgState.length ? pgState.length : 1);
        uint8_t *io_copy = (uint8_t *)malloc(iosfcState.length ? iosfcState.length : 1);
        if (!pg_copy || !io_copy) {
            free(pg_copy);
            free(io_copy);
            write_err(err_buf, err_buf_len, @"out of memory copying GPU state");
            return false;
        }
        if (pgState.length > 0) memcpy(pg_copy, pgState.bytes, pgState.length);
        if (iosfcState.length > 0) memcpy(io_copy, iosfcState.bytes, iosfcState.length);

        if (recreate_for_live_resume) {
            os_unfair_lock_lock(&h->lock);
            bool ok = build_devices_locked(h, pgState, iosfcState, err_buf, err_buf_len);
            os_unfair_lock_unlock(&h->lock);
            if (!ok) {
                free(pg_copy);
                free(io_copy);
                return false;
            }
            if (atomic_load_explicit(&h->active_viewers, memory_order_acquire) > 0) {
                dispatch_async(h->disp_queue, ^{
                    encode_latest_frame_async(h, true);
                });
            }
        }

        *out_pg_buf = pg_copy;
        *out_pg_len = pgState.length;
        *out_iosfc_buf = io_copy;
        *out_iosfc_len = iosfcState.length;
        return true;
    }
}

void nai_pvg_free_buf(uint8_t *buf) {
    free(buf);
}

bool nai_pvg_get_display_info(NaiPvgHandle *h, NaiDisplayFrameInfo *out_info) {
    if (!h || !out_info) return false;
    memset(out_info, 0, sizeof(*out_info));
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDisplay> disp = h->display;
        os_unfair_lock_unlock(&h->lock);
        if (!disp) return false;

        bool has_viewers = atomic_load_explicit(&h->active_viewers, memory_order_acquire) > 0;
        bool kick_encode = false;
        os_unfair_lock_lock(&h->frame_lock);
        if (has_viewers) {
            if (!ensure_ring_locked(h, h->cur_width, h->cur_height, disp.minimumTextureUsage)) {
                os_unfair_lock_unlock(&h->frame_lock);
                return false;
            }
            kick_encode = (h->frame_seq == 0 && disp.guestPresentCount > 0);
        }
        fill_frame_info_locked(h, out_info);
        os_unfair_lock_unlock(&h->frame_lock);

        if (kick_encode) {
            dispatch_async(h->disp_queue, ^{
                encode_latest_frame_async(h, true);
            });
        }
        return true;
    }
}

void nai_pvg_viewer_attach(NaiPvgHandle *h) {
    if (!h || !atomic_load_explicit(&h->alive, memory_order_acquire)) return;
    atomic_fetch_add_explicit(&h->active_viewers, 1, memory_order_acq_rel);
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDisplay> disp = h->display;
        os_unfair_lock_unlock(&h->lock);
        if (disp) {
            os_unfair_lock_lock(&h->frame_lock);
            (void)ensure_ring_locked(h, h->cur_width, h->cur_height, disp.minimumTextureUsage);
            os_unfair_lock_unlock(&h->frame_lock);
        }
    }
    dispatch_async(h->disp_queue, ^{
        encode_latest_frame_async(h, true);
    });
}

void nai_pvg_viewer_detach(NaiPvgHandle *h) {
    if (!h) return;
    int prev = atomic_load_explicit(&h->active_viewers, memory_order_acquire);
    int next = prev;
    while (prev > 0) {
        next = prev - 1;
        if (atomic_compare_exchange_weak_explicit(
                &h->active_viewers, &prev, next,
                memory_order_acq_rel, memory_order_acquire)) {
            break;
        }
    }
    if (prev == 1 && next == 0) {
        @autoreleasepool {
            IOSurfaceRef old_surfaces[NAI_PVG_RING_SLOTS] = { NULL };
            os_unfair_lock_lock(&h->frame_lock);
            if (atomic_load_explicit(&h->active_viewers, memory_order_acquire) == 0) {
                detach_ring_locked(h, old_surfaces);
            }
            os_unfair_lock_unlock(&h->frame_lock);
            retire_surfaces_delayed(old_surfaces);
        }
    }
}

void nai_pvg_set_min_frame_interval_ns(NaiPvgHandle *h, uint64_t min_interval_ns) {
    if (!h) return;
    atomic_store_explicit(&h->min_frame_interval_ns, min_interval_ns, memory_order_release);
}

bool nai_pvg_reconfigure_display(
    NaiPvgHandle *h,
    uint32_t      width,
    uint32_t      height,
    uint32_t      refresh_hz,
    uint32_t      scale_mode,
    char         *err_buf,
    size_t        err_buf_len
) {
    if (!h || !h->cfg.display_enabled || !atomic_load_explicit(&h->alive, memory_order_acquire)) {
        write_err(err_buf, err_buf_len, @"display handle not active");
        return false;
    }
    if (refresh_hz == 0) refresh_hz = 60;

    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        uint32_t cur_scale = normalize_display_scale(h->cfg.display_scale, h->cfg.display_hidpi);
        uint32_t new_scale = (scale_mode == 0u) ? cur_scale : normalize_display_scale(scale_mode, false);
        sanitize_display_dims(&width, &height, new_scale);

        id<PGDisplay> disp = h->display;
        id<PGDevice> pgdev = h->pgdev;
        if (!pgdev || (!disp && new_scale == cur_scale)) {
            os_unfair_lock_unlock(&h->lock);
            write_err(err_buf, err_buf_len, @"PGDevice/PGDisplay not active");
            return false;
        }

        if (new_scale == cur_scale
            && width == h->cur_width
            && height == h->cur_height
            && refresh_hz == h->cfg.display_refresh_hz) {
            os_unfair_lock_unlock(&h->lock);
            return true;
        }

        /* Resolution or HiDPI scale changed: hot-rebuild PGDisplay with updated
         * sizeInMillimeters (maintaining ~227 PPI in HiDPI), scaleFactor, and modeList
         * so macOS WindowServer immediately adopts the new geometry. */
        id<PGDisplay> old_disp = h->display;
        h->display = nil;
        uint32_t prev_serial = h->display_serial;
        h->display_serial = next_display_serial();
        os_unfair_lock_unlock(&h->lock);

        if (old_disp) {
            SEL unplugSel = @selector(unplug);
            if ([old_disp respondsToSelector:unplugSel]) {
                ((void (*)(id, SEL))objc_msgSend)(old_disp, unplugSel);
            }
            old_disp = nil;
        }

        os_unfair_lock_lock(&h->lock);
        id<PGDisplay> new_disp = create_pg_display_for_device(
            h,
            pgdev,
            width,
            height,
            refresh_hz,
            new_scale,
            false,
            err_buf,
            err_buf_len
        );
        if (!new_disp) {
            /* Attempt to restore previous serial if creation failed. */
            h->display_serial = prev_serial;
            os_unfair_lock_unlock(&h->lock);
            return false;
        }
        h->display = new_disp;
        h->cfg.display_width = width;
        h->cfg.display_height = height;
        h->cfg.display_refresh_hz = refresh_hz;
        h->cfg.display_scale = new_scale;
        h->cfg.display_hidpi = (new_scale >= 2u);
        atomic_store_explicit(&h->scale_factor, new_scale, memory_order_release);
        os_unfair_lock_unlock(&h->lock);

        os_unfair_lock_lock(&h->frame_lock);
        h->cur_width = width;
        h->cur_height = height;
        os_unfair_lock_unlock(&h->frame_lock);

        if (atomic_load_explicit(&h->active_viewers, memory_order_acquire) > 0) {
            dispatch_async(h->disp_queue, ^{
                encode_latest_frame_async(h, true);
            });
        }
        return true;
    }
}

bool nai_pvg_set_display_mode(
    NaiPvgHandle *h,
    uint32_t      width,
    uint32_t      height,
    uint32_t      refresh_hz
) {
    return nai_pvg_reconfigure_display(h, width, height, refresh_hz, 0u, NULL, 0);
}

bool nai_pvg_capture_png(
    NaiPvgHandle *h,
    const char   *path_utf8,
    uint32_t     *out_width,
    uint32_t     *out_height,
    char         *err_buf,
    size_t        err_buf_len
) {
    if (!h || !path_utf8) {
        write_err(err_buf, err_buf_len, @"invalid argument to nai_pvg_capture_png");
        return false;
    }
    @autoreleasepool {
        os_unfair_lock_lock(&h->lock);
        id<PGDisplay> disp = h->display;
        os_unfair_lock_unlock(&h->lock);
        if (!disp) {
            write_err(err_buf, err_buf_len, @"display not active");
            return false;
        }

        os_unfair_lock_lock(&h->frame_lock);
        uint32_t w = h->cur_width;
        uint32_t hp = h->cur_height;
        bool use_ring = (atomic_load_explicit(&h->active_viewers, memory_order_acquire) > 0);
        uint32_t slot = 0;
        uint64_t encode_epoch = 0;
        id<MTLTexture> tex = nil;
        if (use_ring) {
            if (!ensure_ring_locked(h, w, hp, disp.minimumTextureUsage)) {
                os_unfair_lock_unlock(&h->frame_lock);
                write_err(err_buf, err_buf_len, @"failed to allocate IOSurface ring");
                return false;
            }
            slot = h->next_write_slot % NAI_PVG_RING_SLOTS;
            h->next_write_slot = (slot + 1) % NAI_PVG_RING_SLOTS;
            encode_epoch = h->ring_epoch;
            tex = h->ring_textures[slot];
        }
        os_unfair_lock_unlock(&h->frame_lock);

        if (!use_ring && w > 0 && hp > 0) {
            /*
             * One-shot screenshot with no live viewer attached: use a single ephemeral
             * Metal texture instead of allocating a persistent 3-slot global IOSurface ring,
             * so ARC reclaims the texture immediately before returning.
             */
            MTLTextureDescriptor *td = [MTLTextureDescriptor
                texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                             width:w
                                            height:hp
                                         mipmapped:NO];
            td.storageMode = MTLStorageModeShared;
            td.usage = disp.minimumTextureUsage | MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
            tex = [h->mtl_device newTextureWithDescriptor:td];
        }

        if (!tex || w == 0 || hp == 0) {
            write_err(err_buf, err_buf_len, @"failed to allocate frame texture");
            return false;
        }

        id<MTLCommandBuffer> cb = [h->cmd_queue commandBuffer];
        MTLRegion region = MTLRegionMake2D(0, 0, w, hp);
        bool encoded = [disp encodeCurrentFrameToCommandBuffer:cb texture:tex region:region];
        if (encoded) {
            [cb commit];
            [cb waitUntilCompleted];
            if (use_ring) {
                os_unfair_lock_lock(&h->frame_lock);
                if (h->ring_epoch == encode_epoch) {
                    h->active_slot = slot;
                    h->frame_seq += 1;
                }
                os_unfair_lock_unlock(&h->frame_lock);
            }
        }

        size_t bytes_per_row = (size_t)w * 4;
        size_t total_bytes = bytes_per_row * (size_t)hp;
        uint8_t *pixels = (uint8_t *)malloc(total_bytes);
        if (!pixels) {
            write_err(err_buf, err_buf_len, @"out of memory for PNG readback");
            return false;
        }
        [tex getBytes:pixels bytesPerRow:bytes_per_row fromRegion:region mipmapLevel:0];

        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGBitmapInfo bi = (CGBitmapInfo)kCGBitmapByteOrder32Little | (CGBitmapInfo)kCGImageAlphaNoneSkipFirst;
        CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, pixels, total_bytes, NULL);
        CGImageRef img = CGImageCreate(
            w, hp, 8, 32, bytes_per_row, cs, bi, provider, NULL, false, kCGRenderingIntentDefault
        );

        bool ok = false;
        if (img) {
            NSString *path = [NSString stringWithUTF8String:path_utf8];
            NSURL *url = [NSURL fileURLWithPath:path];
            CGImageDestinationRef dest = CGImageDestinationCreateWithURL(
                (__bridge CFURLRef)url,
                (__bridge CFStringRef)UTTypePNG.identifier,
                1,
                NULL
            );
            if (dest) {
                CGImageDestinationAddImage(dest, img, NULL);
                ok = CGImageDestinationFinalize(dest);
                CFRelease(dest);
                if (!ok) {
                    write_err(err_buf, err_buf_len, @"CGImageDestinationFinalize failed");
                }
            } else {
                write_err(err_buf, err_buf_len, @"CGImageDestinationCreateWithURL failed");
            }
            CGImageRelease(img);
        } else {
            write_err(err_buf, err_buf_len, @"CGImageCreate failed");
        }

        CGDataProviderRelease(provider);
        CGColorSpaceRelease(cs);
        free(pixels);

        if (ok) {
            if (out_width) *out_width = w;
            if (out_height) *out_height = hp;
        }
        return ok;
    }
}

void nai_pvg_get_stats(NaiPvgHandle *h, NaiPvgStats *out_stats) {
    if (!h || !out_stats) return;
    memset(out_stats, 0, sizeof(*out_stats));
    @autoreleasepool {
        os_unfair_lock_lock(&h->frame_lock);
        out_stats->width = h->cur_width;
        out_stats->height = h->cur_height;
        uint32_t sf = (uint32_t)atomic_load_explicit(&h->scale_factor, memory_order_acquire);
        out_stats->scale_factor = sf ? sf : 1u;
        out_stats->frame_seq = h->frame_seq;
        out_stats->epoch = h->ring_epoch;
        os_unfair_lock_unlock(&h->frame_lock);

        os_unfair_lock_lock(&h->lock);
        id<PGDisplay> disp = h->display;
        os_unfair_lock_unlock(&h->lock);
        if (disp) {
            out_stats->guest_present_count = (uint64_t)disp.guestPresentCount;
            out_stats->host_present_count  = (uint64_t)disp.hostPresentCount;
        }
        out_stats->gfx_irq_count   = (uint64_t)atomic_load(&h->gfx_irq_count);
        out_stats->iosfc_irq_count = (uint64_t)atomic_load(&h->iosfc_irq_count);
    }
}

bool nai_pvg_process_isolation_enabled(const NaiPvgHandle *h) {
    if (!h) return false;
    return atomic_load_explicit(&h->process_isolation, memory_order_acquire);
}
