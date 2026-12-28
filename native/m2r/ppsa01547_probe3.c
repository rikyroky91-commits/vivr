/* ppsa01547_probe3.c - READ-ONLY live verification of AGC/Pad GOT slots & EU upscaler cluster.
 * Never writes to game memory, never stops the game, logs to /data/vivr/ppsa01547-probe3.txt.
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/klog.h>
#include <ps5/mdbg.h>

#define TITLE_ID "PPSA01547"
#define AUTHID_DEBUGGER UINT64_C(0x4800000000010003)
#define LOG_PATH "/data/vivr/ppsa01547-probe3.txt"

typedef struct app_info {
    uint32_t app_id;
    uint64_t unknown1;
    uint32_t app_type;
    char title_id[10];
    char unknown2[0x3c];
} app_info_t;
int sceKernelGetAppInfo(pid_t pid, app_info_t *info);

static FILE *g_fp;
static void out(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void out(const char *fmt, ...) {
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    fputs(line, stdout);
    fflush(stdout);
    if (g_fp) { fputs(line, g_fp); fflush(g_fp); }
    klog_printf("probe3: %s", line);
}
static void raise_rights(void) {
    static const uint8_t caps[16] = {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff};
    const pid_t self = getpid();
    if (kernel_get_ucred_authid(self) != AUTHID_DEBUGGER) {
        (void)kernel_set_ucred_authid(self, AUTHID_DEBUGGER);
        (void)kernel_set_ucred_caps(self, caps);
    }
}
static pid_t find_game(void) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    size_t len = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0 || !len) return -1;
    len += len / 4;
    uint8_t *buf = malloc(len);
    if (!buf || sysctl(mib, 4, buf, &len, NULL, 0) != 0) { free(buf); return -1; }
    pid_t found = 0;
    for (uint8_t *p = buf; p + sizeof(int) <= buf + len;) {
        const struct kinfo_proc *ki = (const struct kinfo_proc *)p;
        if (ki->ki_structsize <= 0) break;
        app_info_t ai; memset(&ai, 0, sizeof(ai));
        if (sceKernelGetAppInfo(ki->ki_pid, &ai) == 0 && strstr(ki->ki_comm, "eboot"))
            for (size_t o = 0; o + 9 <= sizeof(ai); o++)
                if (memcmp((const char *)&ai + o, TITLE_ID, 9) == 0)
                    found = ki->ki_pid;
        p += ki->ki_structsize;
    }
    free(buf);
    return found;
}
static int rd(pid_t pid, uintptr_t addr, void *dst, size_t n) {
    memset(dst, 0, n);
    return mdbg_copyout(pid, (intptr_t)addr, dst, n);
}
static uint64_t lib_sym(pid_t pid, const char *lib, const char *sym) {
    uint32_t h = 0;
    if (kernel_dynlib_handle(pid, lib, &h) == 0) {
        const intptr_t a = kernel_dynlib_dlsym(pid, h, sym);
        if (a) return (uint64_t)a;
    }
    return 0;
}
int main(void) {
    mkdir("/data/vivr", 0777);
    g_fp = fopen(LOG_PATH, "w");
    raise_rights();
    const pid_t pid = find_game();
    if (pid <= 0) { out("game not running\nprobe3: done\n"); return 1; }
    const uintptr_t base = (uintptr_t)kernel_dynlib_mapbase_addr(pid, 0);
    out("probe3: pid=%d base=%#lx fw=%#x\n", (int)pid, (unsigned long)base, kernel_get_fw_version());

    const struct { const char *lib, *sym; } syms[] = {
        {"libSceAgc.sprx", "sceAgcDcbSetFlip"},
        {"libSceAgcDriver.sprx", "sceAgcDriverSubmitDcb"},
        {"libSceAgc.sprx", "sceAgcDriverSubmitDcb"},
        {"libScePad.sprx", "scePadReadState"},
        {"libSceVideoOut.sprx", "sceVideoOutSubmitFlip"},
        {"libSceVideoOut.sprx", "sceVideoOutRegisterBuffers2"},
    };
    uint64_t vals[6] = {0};
    for (int i = 0; i < 6; i++) {
        vals[i] = lib_sym(pid, syms[i].lib, syms[i].sym);
        out("dlsym %-24s (%s) = %#018llx\n", syms[i].sym, syms[i].lib, (unsigned long long)vals[i]);
    }
    /* Scan PLTGOT [0xa346100..0xa347a00) */
    uint64_t got[0x1900 / 8];
    if (rd(pid, base + 0xa346100u, got, sizeof(got)) == 0) {
        out("--- PLTGOT matches ---\n");
        for (size_t i = 0; i < sizeof(got)/sizeof(got[0]); i++) {
            for (int k = 0; k < 6; k++) {
                if (vals[k] && got[i] == vals[k]) {
                    const uint32_t gva = 0xa346100u + (uint32_t)(i * 8);
                    out("  GOT +%#x = %#018llx (%s)\n", gva, (unsigned long long)got[i], syms[k].sym);
                }
            }
        }
    }
    /* Check stubs 0x8ec64d0..0x8ec9280 pointing to matched GOTs */
    uint8_t plt[0x8ec9280u - 0x8ec64d0u];
    if (rd(pid, base + 0x8ec64d0u, plt, sizeof(plt)) == 0) {
        out("--- PLT stub matches ---\n");
        for (uint32_t off = 0; off + 6 <= sizeof(plt); off += 16) {
            if (plt[off] == 0xff && plt[off+1] == 0x25) {
                int32_t disp = 0; memcpy(&disp, plt + off + 2, 4);
                const uint32_t sva = 0x8ec64d0u + off;
                const uint32_t gva = (uint32_t)(sva + 6 + (int64_t)disp);
                if (gva == 0xa3477b8u || gva == 0xa347578u || gva == 0xa346878u) {
                    uint64_t gv = 0; rd(pid, base + gva, &gv, 8);
                    out("  STUB @%#x -> GOT +%#x = %#018llx\n", sva, gva, (unsigned long long)gv);
                }
            }
        }
    }
    /* Verify EU upscaler cluster live */
    out("--- EU upscaler cluster live ---\n");
    uint64_t act = 0, p_vt = 0, f_vt = 0, p_s13 = 0, f_s13 = 0, flag = 0;
    uint32_t p_mode = 0, f_mode = 0;
    rd(pid, base + 0xb32ed18u, &act, 8);
    rd(pid, base + 0xb32f750u, &p_vt, 8);
    rd(pid, base + 0xb32f758u, &p_mode, 4);
    rd(pid, base + 0xb32f990u, &f_vt, 8);
    rd(pid, base + 0xb32f998u, &f_mode, 4);
    rd(pid, base + 0xa2a8598u, &p_s13, 8);
    rd(pid, base + 0xa2a8638u, &f_s13, 8);
    rd(pid, base + 0xe003cd0u, &flag, 8);
    out("  MV_ACTIVE (0xb32ed18)  = %#llx (off +%#llx)\n", (unsigned long long)act, (unsigned long long)(act - base));
    out("  MV_OBJ_PSSR (0xb32f750) vt=%#llx (off +%#llx) mode=%u\n", (unsigned long long)p_vt, (unsigned long long)(p_vt - base), p_mode);
    out("  MV_OBJ_FB   (0xb32f990) vt=%#llx (off +%#llx) mode=%u\n", (unsigned long long)f_vt, (unsigned long long)(f_vt - base), f_mode);
    out("  PSSR slot13 (0xa2a8598) = %#llx (off +%#llx, want 0x61f5780)\n", (unsigned long long)p_s13, (unsigned long long)(p_s13 - base));
    out("  FB   slot13 (0xa2a8638) = %#llx (off +%#llx, want 0x61f9980)\n", (unsigned long long)f_s13, (unsigned long long)(f_s13 - base));
    out("  PSSR_FLAG   (0xe003cd0) = %#llx\n", (unsigned long long)flag);
    out("probe3: done\n");
    if (g_fp) fclose(g_fp);
    return 0;
}
