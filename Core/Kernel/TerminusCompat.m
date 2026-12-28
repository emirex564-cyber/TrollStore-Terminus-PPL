#import "TerminusCompat.h"
#import "darksword.h"
#import "krw.h"
#import "offsets.h"
#import "../../Vendored/darksword/utils.h"
#import "xpaci.h"
#import "CodeSignMonitor.h"
#import "Logger.h"

#import <UIKit/UIKit.h>
#import <string.h>

// DarkSword exported these globals; vendored code still references them.
// Terminus owns its sockets internally, so the fds are not meaningful here.
int control_socket = -1;
int rw_socket = -1;
uint64_t kernel_base = 0;
uint64_t kernel_slide = 0;

static ds_log_callback_t g_log_callback = NULL;
static ds_progress_callback_t g_progress_callback = NULL;
static uint64_t g_our_proc = 0;
static uint64_t g_our_task = 0;

void ds_set_log_callback(ds_log_callback_t callback) {
    g_log_callback = callback;
}

void ds_set_progress_callback(ds_progress_callback_t callback) {
    g_progress_callback = callback;
}

void ds_reset_progress(void) {
    if (g_progress_callback) g_progress_callback(0.0);
}

static void terminus_log_line(NSString *line) {
    if (!line.length) return;
    if (g_log_callback) g_log_callback(line.UTF8String);
    LOG_INFO("%s", line.UTF8String);
}

static void terminus_progress(double p) {
    if (g_progress_callback) g_progress_callback(p);
}

#pragma mark - Session

int ds_run(void) {
    if (krw_is_ready()) {
        KRWInfo info = krw_info();
        kernel_base = info.kernelBase;
        kernel_slide = info.kernelSlide;
        return 0;
    }

    terminus_progress(0.05);
    int status = krw_init(^(NSString *line) {
        terminus_log_line(line);
        if ([line containsString:@"KASLR RESOLVED"] ||
            [line containsString:@"KASLR CACHE HIT"]) {
            terminus_progress(0.5);
        }
    });

    if (status != KRWStatusOK) {
        NSString *err = krw_last_error();
        LOG_ERROR("krw_init failed (%d): %s", status,
                  err.length ? err.UTF8String : "unknown");
        return status;
    }

    KRWInfo info = krw_info();
    kernel_base = info.kernelBase;
    kernel_slide = info.kernelSlide;
    g_our_proc = 0;
    g_our_task = 0;
    terminus_progress(1.0);
    LOG_INFO("Terminus KRW ready — base=0x%llx slide=0x%llx",
             kernel_base, kernel_slide);
    return 0;
}

void terminus_compat_shutdown(void) {
    if (!krw_is_ready()) return;
    int status = krw_deinit();
    if (status != KRWStatusOK) {
        LOG_ERROR("krw_deinit failed (%d): %s", status,
                  krw_last_error().UTF8String ?: "unknown");
    }
    g_our_proc = 0;
    g_our_task = 0;
}

BOOL terminus_compat_has_code_signing_monitor(void) {
    return CodeSignMonitorBlocksTrustCacheInjection(CodeSignMonitorDetect());
}

bool ds_is_ready(void) {
    return krw_is_ready();
}

bool ds_isvalid(uint64_t value) {
    if (!value) return false;
    uint16_t top = (value >> 48) & 0xFFFF;
    return top == 0xFFFF || top == 0xFFFE;
}

uint64_t ds_get_kernel_base(void) {
    if (!kernel_base && krw_is_ready()) kernel_base = krw_info().kernelBase;
    return kernel_base;
}

uint64_t ds_get_kernel_slide(void) {
    if (!kernel_slide && krw_is_ready()) kernel_slide = krw_info().kernelSlide;
    return kernel_slide;
}

#pragma mark - Buffer primitive

void ds_kreadbuf(uint64_t addr, void *buf, uint64_t len) {
    if (!buf || !len) return;
    memset(buf, 0, (size_t)len);
    if (!krw_is_ready()) return;
    int status = krw_kreadbuf(addr, buf, (size_t)len);
    if (status != KRWStatusOK) {
        LOG_ERROR("kreadbuf(0x%llx, %llu) failed: %d", addr, len, status);
        memset(buf, 0, (size_t)len);
    }
}

void ds_kwritebuf(uint64_t addr, const void *buf, uint64_t len) {
    if (!buf || !len) return;
    if (!krw_is_ready()) return;
    int status = krw_kwritebuf(addr, buf, (size_t)len);
    if (status != KRWStatusOK) {
        LOG_ERROR("kwritebuf(0x%llx, %llu) failed: %d", addr, len, status);
    }
}

void ds_kread(uint64_t address, void *buffer, uint64_t size) {
    ds_kreadbuf(address, buffer, size);
}

void ds_kwrite(uint64_t address, void *buffer, uint64_t size) {
    ds_kwritebuf(address, buffer, size);
}

// DarkSword needed a 32-byte-granular read-modify-write for zone elements.
// Terminus kwritebuf already preserves neighbouring bytes and handles
// unaligned, page-crossing ranges, so this is a direct write.
void ds_kwritezoneelement(uint64_t dst, const void *src, uint64_t len) {
    ds_kwritebuf(dst, src, len);
}

#pragma mark - Scalars

uint64_t ds_kread64(uint64_t address) {
    uint64_t v = 0;
    ds_kreadbuf(address, &v, sizeof(v));
    return v;
}

uint32_t ds_kread32(uint64_t address) {
    uint32_t v = 0;
    ds_kreadbuf(address, &v, sizeof(v));
    return v;
}

uint16_t ds_kread16(uint64_t addr) {
    uint16_t v = 0;
    ds_kreadbuf(addr, &v, sizeof(v));
    return v;
}

uint8_t ds_kread8(uint64_t addr) {
    uint8_t v = 0;
    ds_kreadbuf(addr, &v, sizeof(v));
    return v;
}

void ds_kwrite64(uint64_t address, uint64_t value) {
    ds_kwritebuf(address, &value, sizeof(value));
}

void ds_kwrite32(uint64_t address, uint32_t value) {
    ds_kwritebuf(address, &value, sizeof(value));
}

void ds_kwrite16(uint64_t addr, uint16_t val) {
    ds_kwritebuf(addr, &val, sizeof(val));
}

void ds_kwrite8(uint64_t what, uint8_t val) {
    ds_kwritebuf(what, &val, sizeof(val));
}

#pragma mark - Pointers

uint64_t ds_kreadptr(uint64_t va) {
    return xpaci(ds_kread64(va));
}

uint64_t ds_kreadsmrptr(uint64_t va) {
    uint64_t value = ds_kreadptr(va);
    uint64_t bits = (smr_base << (62 - t1sz_boot));
    if ((value & bits) == 0) {
        return ((value & (0xFFFFFFFFFFFFC000ULL & ~bits)) | bits);
    }
    return (value & 0xFFFFFFFFFFFFFFE0ULL);
}

uint64_t ds_kallocarrdec(uint64_t ptr) {
    uint64_t shift = 64 - t1sz_boot - 1;
    uint64_t zone_mask = 1ULL << shift;
    if (ptr & zone_mask) {
        ptr &= ~0x1FULL;
    } else {
        ptr &= ~0x3FFFULL;
        ptr |= zone_mask;
    }
    return ptr;
}

void ds_khexdump(uint64_t addr, size_t size) {
    if (!size) return;
    uint8_t *buf = malloc(size);
    if (!buf) return;
    ds_kreadbuf(addr, buf, size);
    hexdump(buf, size);
    free(buf);
}

#pragma mark - Process / task

uint64_t ds_get_our_proc(void) {
    if (!g_our_proc) g_our_proc = ourproc();
    return g_our_proc;
}

uint64_t ds_get_our_task(void) {
    if (!g_our_task) {
        uint64_t proc = ds_get_our_proc();
        if (proc) g_our_task = taskbyproc(proc);
    }
    return g_our_task;
}

// DarkSword-specific socket/PCB discovery. Terminus finds its own carrier
// internally; the post-exploit code only reaches these through fallback proc
// lookups, which must fail closed so the dynamic allproc scan is used instead.
uint64_t ds_get_pcbinfo(void) { return 0; }
uint64_t ds_get_rw_socket_pcb(void) { return 0; }