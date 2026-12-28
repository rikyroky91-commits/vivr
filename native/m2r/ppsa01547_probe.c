/* ppsa01547_probe.c - READ-ONLY live console probe for PPSA01547 (GTA VI EU) on PS5 14.42.
 *
 * Strictly read-only with respect to the game process (mdbg_copyout / kernel_dynlib_* / sysctl only).
 * Never writes to game memory, never stops the game, never writes outside /data/vivr/.
 * Report: /data/vivr/ppsa01547-probe.txt
 */
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <time.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/klog.h>
#include <ps5/mdbg.h>

#include "../vivr_dir.h"

#define TITLE_ID "PPSA01547"
#define AUTHID_DEBUGGER UINT64_C(0x4800000000010003)
#define LOG_PATH VIVR_DIR "ppsa01547-probe.txt"
#define WAIT_LAUNCH_S 180
#define SETTLE_S 25
#define POLL_MS 200

/* Statically confirmed EU ELF VAs from OFFSETS-PPSA01547-WIP.md */
#define EU_REG_STUB       0x8ec7900u
#define EU_REG_GOT        0xa346b38u
#define EU_SF_STUB        0x8ec7960u
#define EU_SF_GOT         0xa346b68u
#define EU_ALLOC2_STUB    0x8ec6980u
#define EU_ALLOC2_GOT     0xa346378u
#define EU_PSSR_STUB      0x8ec7540u
#define EU_PSSR_GOT       0xa346228u
#define EU_PSSR_FLAG      0xe003cd0u
#define EU_PSSR_RESOLVER  0x61f4a00u
#define EU_PRO_MODE       0x61f4a3au
#define EU_CAVE_VA        0x8eca000u
#define EU_CAVE_LEN       0x2000u
#define EU_EBOOT_END      0xf52b000u
#define EU_TILEHEAP_ORIG  UINT64_C(0x185c00000)

static const uint32_t EU_TILEHEAP_SITES[] = {
    0x806e3b, 0xc41dd8, 0xc42009, 0x63b8558, 0x66c1db2,
    0x83f7794, 0x83f7b84, 0x84b84b4, 0x8a6d8cc, 0x8a6df48
};

typedef struct app_info {
    uint32_t app_id;
    uint64_t unknown1;
    uint32_t app_type;
    char title_id[10];
    char unknown2[0x3c];
} app_info_t;
int sceKernelGetAppInfo(pid_t pid, app_info_t *info);

typedef struct notify_request {
    char useless1[45];
    char message[3075];
} notify_request_t;
int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

static void notify(const char *msg) {
    notify_request_t req;
    memset(&req, 0, sizeof(req));
    snprintf(req.message, sizeof(req.message), "%s", msg);
    (void)sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

static void out(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void out(const char *fmt, ...) {
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    size_t len = (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1;
    fputs(line, stdout);
    fflush(stdout);
    klog_printf("p01547probe: %s", line);
    int fd = open(LOG_PATH, O_WRONLY | O_CREAT | O_APPEND, 0777);
    if (fd >= 0) {
        (void)!write(fd, line, len);
        close(fd);
    }
}

static void sleep_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static void raise_rights(void) {
    static const uint8_t caps[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const pid_t self = getpid();
    if (kernel_get_ucred_authid(self) != AUTHID_DEBUGGER) {
        (void)kernel_set_ucred_authid(self, AUTHID_DEBUGGER);
        (void)kernel_set_ucred_caps(self, caps);
    }
}

static pid_t find_game(void) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    size_t len = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0 || len == 0)
        return 0;
    len += len / 4;
    uint8_t *buf = malloc(len);
    if (!buf || sysctl(mib, 4, buf, &len, NULL, 0) != 0) {
        free(buf);
        return 0;
    }
    pid_t found = 0;
    for (uint8_t *p = buf; p + sizeof(int) <= buf + len;) {
        const struct kinfo_proc *ki = (const struct kinfo_proc *)p;
        if (ki->ki_structsize <= 0)
            break;
        app_info_t ai;
        memset(&ai, 0, sizeof(ai));
        if (sceKernelGetAppInfo(ki->ki_pid, &ai) == 0 && strstr(ki->ki_comm, "eboot") != NULL) {
            for (size_t o = 0; o + 9 <= sizeof(ai); o++) {
                if (memcmp((const char *)&ai + o, TITLE_ID, 9) == 0) {
                    found = ki->ki_pid;
                    break;
                }
            }
        }
        if (found)
            break;
        p += ki->ki_structsize;
    }
    free(buf);
    return found;
}

static int rd(pid_t pid, uintptr_t addr, void *dst, size_t n) {
    memset(dst, 0, n);
    return mdbg_copyout(pid, (intptr_t)addr, dst, n);
}

static uintptr_t lib_sym(pid_t pid, const char *const *libs, int nlibs, const char *sym, const char **hit) {
    for (int i = 0; i < nlibs; i++) {
        uint32_t h = 0;
        if (kernel_dynlib_handle(pid, libs[i], &h) == 0) {
            const intptr_t a = kernel_dynlib_dlsym(pid, h, sym);
            if (a) {
                if (hit)
                    *hit = libs[i];
                return (uintptr_t)a;
            }
        }
    }
    if (hit)
        *hit = NULL;
    return 0;
}

static void dump_stub(pid_t pid, uintptr_t base, const char *name, uint32_t va, uint32_t got_va) {
    uint8_t b[16];
    uint64_t gv = 0;
    int r1 = rd(pid, base + va, b, sizeof(b));
    int r2 = rd(pid, base + got_va, &gv, 8);
    if (r1 != 0) {
        out("stub %-28s @0x%x: READ ERR (%d)\n", name, va, r1);
        return;
    }
    int32_t disp = 0;
    memcpy(&disp, b + 2, 4);
    uintptr_t target_got = (b[0] == 0xff && b[1] == 0x25) ? (va + 6u + (uintptr_t)(intptr_t)disp) : 0;
    out("stub %-28s @0x%x: %02x%02x%02x%02x%02x%02x %02x%02x | target_got=0x%lx (want 0x%x) | got_rc=%d val=0x%016lx\n",
        name, va, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        (unsigned long)target_got, got_va, r2, (unsigned long)gv);
}

static void check_range_zeros(pid_t pid, uintptr_t base, const char *tag, uint32_t start, uint32_t end) {
    static uint8_t page[0x1000];
    uint32_t readable = 0, zero_pages = 0, nonzero_pages = 0;
    uint32_t first_nz = 0;
    int have_nz = 0;
    int run_start = -1;
    out("--- %s [0x%x..0x%x) ---\n", tag, start, end);
    for (uint32_t va = start; va < end; va += 0x1000) {
        int rc = rd(pid, base + va, page, sizeof(page));
        if (rc != 0) {
            if (run_start >= 0) {
                out("  ZERO RUN: 0x%x..0x%x (%u KiB)\n", (unsigned)run_start, va, (va - (unsigned)run_start) / 1024u);
                run_start = -1;
            }
            continue;
        }
        readable++;
        int nz = 0;
        for (size_t i = 0; i < sizeof(page); i++) {
            if (page[i] != 0) {
                nz = 1;
                if (!have_nz) {
                    have_nz = 1;
                    first_nz = va + (uint32_t)i;
                }
                break;
            }
        }
        if (nz) {
            nonzero_pages++;
            if (run_start >= 0) {
                out("  ZERO RUN: 0x%x..0x%x (%u KiB)\n", (unsigned)run_start, va, (va - (unsigned)run_start) / 1024u);
                run_start = -1;
            }
        } else {
            zero_pages++;
            if (run_start < 0)
                run_start = (int)va;
        }
    }
    if (run_start >= 0) {
        out("  ZERO RUN: 0x%x..0x%x (%u KiB)\n", (unsigned)run_start, end, (end - (unsigned)run_start) / 1024u);
    }
    out("  summary: readable=%u zero=%u nonzero=%u", readable, zero_pages, nonzero_pages);
    if (have_nz)
        out(" first_nz=0x%x\n", first_nz);
    else
        out(" first_nz=NONE\n");
}

static void dump_vmmap_near_eboot(pid_t pid, uintptr_t base) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, (int)pid};
    size_t sz = 0;
    if (sysctl(mib, 4, NULL, &sz, NULL, 0) != 0 || sz == 0) {
        out("vmmap: sysctl size failed\n");
        return;
    }
    sz += sz / 2;
    uint8_t *buf = malloc(sz);
    if (!buf || sysctl(mib, 4, buf, &sz, NULL, 0) != 0) {
        free(buf);
        out("vmmap: sysctl read failed\n");
        return;
    }
    out("--- vmmap entries around eboot (base=0x%lx) ---\n", (unsigned long)base);
    int count = 0;
    for (uint8_t *p = buf; p + 8 <= buf + sz;) {
        const struct kinfo_vmentry *ve = (const struct kinfo_vmentry *)p;
        if (ve->kve_structsize <= 0)
            break;
        if (ve->kve_start >= base && ve->kve_start < base + 0x20000000ull) {
            out("  0x%012lx..0x%012lx (off +0x%08lx..+0x%08lx) prot=0x%x type=%d path=%s\n",
                (unsigned long)ve->kve_start, (unsigned long)ve->kve_end,
                (unsigned long)(ve->kve_start - base), (unsigned long)(ve->kve_end - base),
                (unsigned)ve->kve_protection, (int)ve->kve_type, ve->kve_path);
            count++;
        }
        p += ve->kve_structsize;
    }
    out("vmmap: %d entries near eboot\n", count);
    free(buf);
}

static void read_once(pid_t pid, uintptr_t base, const char *phase) {
    out("\n=== PHASE: %s (pid=%d base=0x%lx) ===\n", phase, (int)pid, (unsigned long)base);

    const char *const vlibs[] = {"libSceVideoOut.sprx", "libSceVideoOut_sys.sprx"};
    const char *const klibs[] = {"libkernel.sprx", "libkernel_sys.sprx", "libkernel_web.sprx"};
    const char *hit = NULL;

    uintptr_t s_reg = lib_sym(pid, vlibs, 2, "sceVideoOutRegisterBuffers2", &hit);
    out("dlsym sceVideoOutRegisterBuffers2      = 0x%016lx (%s)\n", (unsigned long)s_reg, hit ? hit : "MISS");
    uintptr_t s_flip = lib_sym(pid, vlibs, 2, "sceVideoOutSubmitFlip", &hit);
    out("dlsym sceVideoOutSubmitFlip            = 0x%016lx (%s)\n", (unsigned long)s_flip, hit ? hit : "MISS");
    uintptr_t s_main = lib_sym(pid, klibs, 3, "sceKernelAllocateMainDirectMemory", &hit);
    out("dlsym sceKernelAllocateMainDirectMemory= 0x%016lx (%s)\n", (unsigned long)s_main, hit ? hit : "MISS");
    uintptr_t s_alloc = lib_sym(pid, klibs, 3, "sceKernelAllocateDirectMemory", &hit);
    out("dlsym sceKernelAllocateDirectMemory    = 0x%016lx (%s)\n", (unsigned long)s_alloc, hit ? hit : "MISS");
    uintptr_t s_map = lib_sym(pid, klibs, 3, "sceKernelMapDirectMemory", &hit);
    out("dlsym sceKernelMapDirectMemory         = 0x%016lx (%s)\n", (unsigned long)s_map, hit ? hit : "MISS");
    uintptr_t s_dms = lib_sym(pid, klibs, 3, "sceKernelGetDirectMemorySize", &hit);
    out("dlsym sceKernelGetDirectMemorySize     = 0x%016lx (%s)\n", (unsigned long)s_dms, hit ? hit : "MISS");
    uintptr_t s_avail = lib_sym(pid, klibs, 3, "sceKernelAvailableDirectMemorySize", &hit);
    out("dlsym sceKernelAvailableDirectMemSize  = 0x%016lx (%s)\n", (unsigned long)s_avail, hit ? hit : "MISS");
    uintptr_t s_mmap = lib_sym(pid, klibs, 3, "mmap", &hit);
    out("dlsym mmap                             = 0x%016lx (%s)\n", (unsigned long)s_mmap, hit ? hit : "MISS");
    uintptr_t s_mp = lib_sym(pid, klibs, 3, "mprotect", &hit);
    out("dlsym mprotect                         = 0x%016lx (%s)\n", (unsigned long)s_mp, hit ? hit : "MISS");

    /* Find ALL GOT entries matching key dlsym addresses (e.g. true RegisterBuffers2 slot!) */
    out("--- PLTGOT scan [0xa346100..0xa348000) ---\n");
    for (uint32_t g = 0xa346100u; g < 0xa348000u; g += 8u) {
        uint64_t val = 0;
        if (rd(pid, base + g, &val, 8) != 0)
            continue;
        if (val == s_reg || val == s_flip || val == s_main || val == s_alloc || val == s_map) {
            const char *label = val == s_reg ? "sceVideoOutRegisterBuffers2"
                              : val == s_flip ? "sceVideoOutSubmitFlip"
                              : val == s_main ? "sceKernelAllocateMainDirectMemory"
                              : val == s_alloc ? "sceKernelAllocateDirectMemory"
                              : "sceKernelMapDirectMemory";
            out("  GOT MATCH +0x%x = 0x%016lx (%s)\n", g, (unsigned long)val, label);
        }
    }
    /* Also scan PLT stubs [0x8ec64d0..0x8ec92d0) to find which stub jumps to s_reg GOT */
    out("--- PLT stub scan for RegisterBuffers2 / SubmitFlip / AllocateMain ---\n");
    for (uint32_t sva = 0x8ec64d0u; sva < 0x8ec92d0u; sva += 16u) {
        uint8_t b[6];
        if (rd(pid, base + sva, b, 6) != 0 || b[0] != 0xff || b[1] != 0x25)
            continue;
        int32_t disp = 0;
        memcpy(&disp, b + 2, 4);
        uint32_t got = sva + 6u + (uint32_t)disp;
        uint64_t val = 0;
        if (rd(pid, base + got, &val, 8) != 0)
            continue;
        if (val == s_reg || val == s_flip || val == s_main || val == s_alloc || val == s_map) {
            const char *label = val == s_reg ? "sceVideoOutRegisterBuffers2"
                              : val == s_flip ? "sceVideoOutSubmitFlip"
                              : val == s_main ? "sceKernelAllocateMainDirectMemory"
                              : val == s_alloc ? "sceKernelAllocateDirectMemory"
                              : "sceKernelMapDirectMemory";
            out("  STUB MATCH @0x%x -> GOT 0x%x = 0x%016lx (%s)\n", sva, got, (unsigned long)val, label);
        }
    }
    /* Also check all vmmap entries containing 0xe6e0000..0xf600000 (explicit check) */
    uint64_t end_probe = 0;
    int r_end = rd(pid, base + 0xe6e3ff8u, &end_probe, 8);
    uint64_t past_probe = 0;
    int r_past = rd(pid, base + 0xe6e4000u, &past_probe, 8);
    uint64_t f52_probe = 0;
    int r_f52 = rd(pid, base + 0xf520000u, &f52_probe, 8);
    out("mem edge: +0xe6e3ff8 rc=%d val=0x%lx | +0xe6e4000 rc=%d val=0x%lx | +0xf520000 rc=%d val=0x%lx\n",
        r_end, (unsigned long)end_probe, r_past, (unsigned long)past_probe, r_f52, (unsigned long)f52_probe);

    dump_stub(pid, base, "RegisterBuffers2_WIP", EU_REG_STUB, EU_REG_GOT);
    dump_stub(pid, base, "SubmitFlip", EU_SF_STUB, EU_SF_GOT);
    dump_stub(pid, base, "AllocateMainDirectMemory", EU_ALLOC2_STUB, EU_ALLOC2_GOT);
    dump_stub(pid, base, "PSSR_check_realGOT", EU_PSSR_STUB, 0xa346958u);

    uint64_t pssr_flag = 0;
    int frc = rd(pid, base + EU_PSSR_FLAG, &pssr_flag, 8);
    uint8_t prom[8] = {0};
    int prc = rd(pid, base + EU_PRO_MODE, prom, sizeof(prom));
    out("PSSR flag @0x%x rc=%d val=0x%016lx | pro_mode @0x%x rc=%d bytes=%02x%02x%02x%02x\n",
        EU_PSSR_FLAG, frc, (unsigned long)pssr_flag,
        EU_PRO_MODE, prc, prom[0], prom[1], prom[2], prom[3]);

    /* Check all 10 TileHeap movabs sites */
    int th_match = 0;
    for (size_t i = 0; i < sizeof(EU_TILEHEAP_SITES) / sizeof(EU_TILEHEAP_SITES[0]); i++) {
        uint64_t v = 0;
        int rc = rd(pid, base + EU_TILEHEAP_SITES[i], &v, 8);
        if (rc == 0 && v == EU_TILEHEAP_ORIG)
            th_match++;
        else
            out("  TileHeap[%zu] @0x%x rc=%d val=0x%016lx (expected 0x%lx)\n",
                i, EU_TILEHEAP_SITES[i], rc, (unsigned long)v, (unsigned long)EU_TILEHEAP_ORIG);
    }
    out("TileHeap sites matching 0x185c00000: %d / 10\n", th_match);

    /* Cave & .bss candidates */
    check_range_zeros(pid, base, "cave", EU_CAVE_VA, EU_CAVE_VA + EU_CAVE_LEN);
    check_range_zeros(pid, base, "bss_tail_ph7", 0xe6d8000u, 0xe6e4000u);
    check_range_zeros(pid, base, "after_ph7", 0xe6e4000u, 0xe6e8000u);
    check_range_zeros(pid, base, "bss_tail_ph8", 0xf520000u, 0xf530000u);
}

int main(void) {
    mkdir(VIVR_DIR_NAME, 0777);
    (void)unlink(LOG_PATH);
    raise_rights();

    uint32_t fw = kernel_get_fw_version();
    out("ppsa01547-probe: READ-ONLY probe started, fw=0x%08x\n", fw);

    pid_t pid = find_game();
    if (pid <= 0) {
        out("waiting up to %d s for %s to start...\n", WAIT_LAUNCH_S, TITLE_ID);
        for (int i = 0; i < WAIT_LAUNCH_S * 1000 / POLL_MS && pid <= 0; i++) {
            sleep_ms(POLL_MS);
            pid = find_game();
        }
    }
    if (pid <= 0) {
        out("ABORT: %s did not start in time\n", TITLE_ID);
        notify("PPSA01547 probe: game did not start.");
        return 1;
    }

    uintptr_t base = 0;
    for (int i = 0; i < 100 && !base; i++) {
        base = (uintptr_t)kernel_dynlib_mapbase_addr(pid, 0);
        if (!base)
            sleep_ms(100);
    }
    if (!base) {
        out("ABORT: cannot read eboot base for pid %d\n", (int)pid);
        return 1;
    }
    out("found %s pid=%d base=0x%lx\n", TITLE_ID, (int)pid, (unsigned long)base);

    dump_vmmap_near_eboot(pid, base);
    read_once(pid, base, "live");

    out("\nppsa01547-probe: done\n");
    notify("PPSA01547 probe: done! See /data/vivr/ppsa01547-probe.txt");
    return 0;
}
