// bs_keycap.m — 真卡机 beta.so/key 收割器（只读观察者）
//
// 用途：注入厂商 Agent 进程（roothide/rootful TweakInject），被动观察
//       CCCrypt 解密 beta.so 容器时使用的 key，连同 beta.so 版本变化
//       一起落盘 /var/mobile/Media/.bs_harvest/，供收割方通过
//       MatisuXCS /api/readfile 轮询取走。
//
// 铁律：只读观察者 —— 不改任何厂商行为、不拦截不阻断、原调用原样放行。
//       csws / sjz 通用（钩的是解密动作本身，与项目无关）。
//
// 落盘文件：
//   .bs_harvest/keycap.json      JSONL：每次大缓冲解密的 key 记录（去重）
//   .bs_harvest/keycap.log       人读日志
//   .bs_harvest/so/beta_<md5_8>.so  beta.so 版本变化时的归档副本
//   .bs_harvest/so/harvest.json  JSONL：beta.so 版本变化记录（md5/size/verhex）
//
// 注入方式：TweakInject（bs_keycap.plist 过滤 BetaScreenTYMDESUJCX8TAgent）。
// 构建期无任何 bspath 逻辑依赖，独立编译。

#import <CommonCrypto/CommonCrypto.h>
#include <sys/mman.h>
#include <errno.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#import <CommonCrypto/CommonDigest.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include "fishhook.h"

#define KC_DIR     "/var/mobile/Media/.bs_harvest"
#define KC_SO_DIR  KC_DIR "/so"
#define KC_JSON    KC_DIR "/keycap.json"
#define KC_HARVEST KC_SO_DIR "/harvest.json"
#define KC_LOG     KC_DIR "/keycap.log"
#define KC_THRESHOLD 100000   // beta.so 容器体量级（010803=124839 / 010804=126110）

// ── 落盘工具 ─────────────────────────────────────────────────────────
static void kc_append(const char *path, const char *text) {
    FILE *f = fopen(path, "a");
    if (!f) return;
    fputs(text, f);
    fclose(f);
}

static void kc_log(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    time_t t = time(NULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    char line[640];
    snprintf(line, sizeof(line), "[%04d/%02d/%02d %02d:%02d:%02d] %s\n",
             tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec, buf);
    kc_append(KC_LOG, line);
}

static void kc_copy_file(const char *src, const char *dst) {
    FILE *in = fopen(src, "rb");
    if (!in) return;
    FILE *out = fopen(dst, "wb");
    if (!out) { fclose(in); return; }
    char buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) fwrite(buf, 1, n, out);
    fclose(in);
    fclose(out);
}

// ── key 捕获（CCCrypt interpose 调我）───────────────────────────────
static volatile long kc_last_key_ts = 0;
static char kc_last_key_hex[129] = {0};

static void kc_capture_key_src(int keyLen, const void *key, size_t dataInLength, const char *src);

static void kc_capture_key(int keyLen, const void *key, size_t dataInLength) {
    kc_capture_key_src(keyLen, key, dataInLength, "oneShot");
}

static const char *kc_proc_role(void) {
    static char role[16] = {0};
    if (!role[0]) {
        struct mach_header_64 *h = (struct mach_header_64 *)_dyld_get_image_header(0);
        const char *nm = h ? _dyld_get_image_name(0) : "";
        if (strstr(nm, "Agent")) snprintf(role, sizeof(role), "agent");
        else snprintf(role, sizeof(role), "app");
    }
    return role;
}

static void kc_capture_key_src(int keyLen, const void *key, size_t dataInLength, const char *src) {
    if (!key || keyLen <= 0 || keyLen > 64) return;
    const unsigned char *k = (const unsigned char *)key;
    char hex[129];
    for (int i = 0; i < keyLen; i++) snprintf(hex + i * 2, 3, "%02x", k[i]);
    hex[keyLen * 2] = 0;

    // 去重：同 key 5 分钟内只记一次
    time_t now = time(NULL);
    if (strcmp(hex, kc_last_key_hex) == 0 && (now - kc_last_key_ts) < 300) return;
    strncpy(kc_last_key_hex, hex, sizeof(kc_last_key_hex) - 1);
    kc_last_key_ts = now;

    // beta.so 版本头（抓 key 时顺手记版本）
    char verhex[16] = {0};
    const char *soPaths[] = {
        "/var/mobile/Media/BetaScreenTYMDESUJCX8T/beta.so",
        "/var/mobile/.bsp/work/beta.so"
    };
    char soSeen[512] = {0};
    for (int i = 0; i < 2; i++) {
        FILE *f = fopen(soPaths[i], "rb");
        if (!f) continue;
        unsigned char h[4] = {0};
        if (fread(h, 1, 4, f) == 4)
            snprintf(verhex, sizeof(verhex), "%02x%02x%02x%02x", h[0], h[1], h[2], h[3]);
        fclose(f);
        break;
    }

    char line[640];
    snprintf(line, sizeof(line),
             "{\"type\":\"key\",\"ts\":%ld,\"img\":\"%s\",\"src\":\"%s\",\"keyLen\":%d,\"key\":\"%s\","
             "\"dataInLen\":%zu,\"ver\":\"%s\"}\n",
             (long)now, kc_proc_role(), src, keyLen, hex, dataInLength, verhex);
    kc_append(KC_JSON, line);
    kc_log("KEY captured img=%s src=%s keyLen=%d dataInLen=%zu ver=%s",
           kc_proc_role(), src, keyLen, dataInLength, verhex);
}

// ── CCCrypt interpose（原样放行，只旁观）────────────────────────────
static int (*g_orig_CCCrypt)(int op, int alg, int options, const void *key,
                             size_t keyLen, const void *iv, const void *dataIn,
                             size_t dataInLength, void *dataOut,
                             size_t dataOutAvailable, size_t *dataOutMoved);

static int kc_CCCrypt(int op, int alg, int options, const void *key,
                      size_t keyLen, const void *iv, const void *dataIn,
                      size_t dataInLength, void *dataOut,
                      size_t dataOutAvailable, size_t *dataOutMoved) {
    int rc = g_orig_CCCrypt(op, alg, options, key, keyLen, iv, dataIn,
                            dataInLength, dataOut, dataOutAvailable, dataOutMoved);
    if (op == kCCDecrypt && dataInLength > KC_THRESHOLD)
        kc_capture_key((int)keyLen, key, dataInLength);
    return rc;
}

// ── CCCryptor 分步 API interpose（key 在 Create 参数里）─────────────
static CCCryptorStatus (*g_orig_CCCryptorCreate)(CCOperation op, CCAlgorithm alg, CCPadding padding,
                                                 const void *key, size_t keyLength,
                                                 const void *iv, CCCryptorRef *cryptorRef);
static CCCryptorStatus (*g_orig_CCCryptorCreateWithMode)(CCOperation op, CCMode mode, CCAlgorithm alg,
                                                         CCPadding padding, const void *key, size_t keyLength,
                                                         const void *iv, const void *tweak, size_t tweakLength,
                                                         int numRounds, CCModeOptions options,
                                                         CCCryptorRef *cryptorRef);
static size_t (*g_orig_CCCryptorUpdate)(CCCryptorRef cryptorRef, const void *dataIn, size_t dataInLength,
                                        void *dataOut, size_t dataOutAvailable, size_t *dataOutMoved);

static CCCryptorStatus kc_CCCryptorCreate(CCOperation op, CCAlgorithm alg, CCPadding padding,
                                          const void *key, size_t keyLength,
                                          const void *iv, CCCryptorRef *cryptorRef) {
    CCCryptorStatus rc = g_orig_CCCryptorCreate(op, alg, padding, key, keyLength, iv, cryptorRef);
    if (key && (keyLength == 16 || keyLength == 24 || keyLength == 32))
        kc_capture_key_src((int)keyLength, key, 0, "create");
    return rc;
}

static CCCryptorStatus kc_CCCryptorCreateWithMode(CCOperation op, CCMode mode, CCAlgorithm alg,
                                                  CCPadding padding, const void *key, size_t keyLength,
                                                  const void *iv, const void *tweak, size_t tweakLength,
                                                  int numRounds, CCModeOptions options,
                                                  CCCryptorRef *cryptorRef) {
    CCCryptorStatus rc = g_orig_CCCryptorCreateWithMode(op, mode, alg, padding, key, keyLength,
                                                        iv, tweak, tweakLength, numRounds, options, cryptorRef);
    if (key && (keyLength == 16 || keyLength == 24 || keyLength == 32))
        kc_capture_key_src((int)keyLength, key, 0, "createWithMode");
    return rc;
}

static size_t kc_CCCryptorUpdate(CCCryptorRef cryptorRef, const void *dataIn, size_t dataInLength,
                                 void *dataOut, size_t dataOutAvailable, size_t *dataOutMoved) {
    size_t rc = g_orig_CCCryptorUpdate(cryptorRef, dataIn, dataInLength, dataOut, dataOutAvailable, dataOutMoved);
    if (dataInLength > KC_THRESHOLD)
        kc_log("UPDATE big-data dataInLen=%zu (key already captured at create)", dataInLength);
    return rc;
}

// ── beta.so 看门狗线程（60s 轮询，md5 变化即归档）───────────────────
static void kc_snapshot_so(void) {
    const char *soPaths[] = {
        "/var/mobile/Media/BetaScreenTYMDESUJCX8T/beta.so",
        "/var/mobile/.bsp/work/beta.so"
    };
    static char last_md5[3][33] = {{0},{0},{0}};
    for (int i = 0; i < 2; i++) {
        FILE *f = fopen(soPaths[i], "rb");
        if (!f) continue;
        unsigned char md[16];
        size_t total = 0;
        CC_MD5_CTX ctx;
        CC_MD5_Init(&ctx);
        unsigned char buf[16384];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) { CC_MD5_Update(&ctx, buf, (unsigned int)n); total += n; }
        fclose(f);
        CC_MD5_Final(md, &ctx);
        char md5hex[33];
        for (int j = 0; j < 16; j++) snprintf(md5hex + j * 2, 3, "%02x", md[j]);
        if (strcmp(md5hex, last_md5[i]) == 0) continue;

        // 变化（或首见）→ 归档 + 记录
        char verhex[16] = {0};
        FILE *hf = fopen(soPaths[i], "rb");
        if (hf) { unsigned char h[4]; if (fread(h, 1, 4, hf) == 4) snprintf(verhex, 16, "%02x%02x%02x%02x", h[0], h[1], h[2], h[3]); fclose(hf); }
        char dst[256];
        snprintf(dst, sizeof(dst), KC_SO_DIR "/beta_%s_%s.so", verhex, md5hex);
        kc_copy_file(soPaths[i], dst);
        char line[512];
        snprintf(line, sizeof(line),
                 "{\"type\":\"so\",\"ts\":%ld,\"ver\":\"%s\",\"md5\":\"%s\",\"size\":%zu,\"src\":\"%s\"}\n",
                 (long)time(NULL), verhex, md5hex, total, soPaths[i]);
        kc_append(KC_HARVEST, line);
        kc_log("SO changed: ver=%s md5=%s size=%zu src=%s -> archived",
               verhex, md5hex, total, soPaths[i]);
        strncpy(last_md5[i], md5hex, 32);
    }
}

static void *g_cc_trampoline = NULL;   // RX: 原 CCCrypt 前 16B + 跳回（v5）
static uintptr_t kc_patched_stub_va = 0;   // v4: 自检锚点

static void *kc_watch_thread(void *arg) {
    (void)arg;
    for (;;) {
        kc_snapshot_so();
        if (g_cc_trampoline) {
            void *real = dlsym(RTLD_DEFAULT, "CCCrypt");
            if (real) {
                uint32_t w0 = *(volatile uint32_t *)real;
                if ((w0 & 0x9f00001f) != 0x90000010)
                    kc_log("ccv5: PATCH GONE (w0=%08x) - page reverted!", w0);
            }
        }
        sleep(60);
    }
    return NULL;
}

// ── v3: agent __stubs._CCCrypt 直改（chained fixups 使 fishhook 失效）──
// IDA 实锤：agent.stock _CCCrypt stub @ vmaddr 0x10003e080（__TEXT file off 相等）
//   adrp x16, got_page; ldr x16, [x16, #0x138]; br x16   (12B)
// got 槽存 &real_CCCrypt → 运行时双校验（指令模式 + 槽值==dlsym）再改写。
static int (*g_real_CCCrypt)(int op, int alg, int options, const void *key,
                             size_t keyLen, const void *iv, const void *dataIn,
                             size_t dataInLength, void *dataOut,
                             size_t dataOutAvailable, size_t *dataOutMoved);

static int kc_cc_hook(int op, int alg, int options, const void *key,
                      size_t keyLen, const void *iv, const void *dataIn,
                      size_t dataInLength, void *dataOut,
                      size_t dataOutAvailable, size_t *dataOutMoved) {
    if (op == 1 && key && (keyLen == 16 || keyLen == 24 || keyLen == 32))
        kc_capture_key_src((int)keyLen, key, dataInLength, "cc");
    int (*tramp)(int, int, int, const void *, size_t, const void *,
                 const void *, size_t, void *, size_t, size_t *) =
        (int (*)(int, int, int, const void *, size_t, const void *,
                 const void *, size_t, void *, size_t, size_t *))g_cc_trampoline;
    return tramp(op, alg, options, key, keyLen, iv, dataIn, dataInLength,
                 dataOut, dataOutAvailable, dataOutMoved);
}

// vm_remap 页改写（bs_patch_text_word v6.23d 同款：16K 对齐 / tmp RX / OVERWRITE）
static int kc_patch_text_bytes(uintptr_t va, const uint32_t *words, int n) {
    mach_port_t self = mach_task_self();
    const vm_size_t PGSZ = (vm_size_t)sysconf(_SC_PAGESIZE);
    vm_address_t page_a = (vm_address_t)(va & ~((vm_address_t)PGSZ - 1));
    vm_address_t tmp = 0;
    kern_return_t kr = vm_allocate(self, &tmp, PGSZ, VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS) { kc_log("ccstub: vm_allocate fail kr=%d", kr); return -1; }
    memcpy((void *)(uintptr_t)tmp, (const void *)page_a, (size_t)PGSZ);
    memcpy((void *)(uintptr_t)(tmp + (va - page_a)), words, (size_t)n * 4);
    if (mprotect((void *)(uintptr_t)tmp, (size_t)PGSZ, PROT_READ | PROT_EXEC) != 0)
        kc_log("ccstub: tmp mprotect RX fail errno=%d", errno);
    vm_address_t dst = page_a;
    vm_prot_t cur = 0, mx = 0;
    kr = vm_remap(self, &dst, PGSZ, 0, VM_FLAGS_OVERWRITE,
                  self, tmp, FALSE, &cur, &mx, VM_INHERIT_COPY);
    vm_deallocate(self, tmp, PGSZ);
    if (kr != KERN_SUCCESS) { kc_log("ccstub: vm_remap fail kr=%d", kr); return -1; }
    mprotect((void *)(uintptr_t)page_a, (size_t)PGSZ, PROT_READ | PROT_EXEC);
    sys_icache_invalidate((void *)va, (size_t)n * 4);
    return 0;
}

// ── v5: 真 CCCrypt 函数入口 trampoline 内联钩（与二进制布局无关）────
// stub 路线已废弃：运行中 agent ≠ agent.stock（+0x4c138 槽是别的函数，两次崩实锤）
static void kc_hook_real_cc(void) {
    void *real = dlsym(RTLD_DEFAULT, "CCCrypt");
    if (!real) { kc_log("ccv5: no CCCrypt"); return; }
    uintptr_t fn = (uintptr_t)real;
    uint32_t insns[4];
    memcpy(insns, (const void *)fn, 16);
    kc_log("ccv5: CCCrypt@%p prologue %08x %08x %08x %08x",
           real, insns[0], insns[1], insns[2], insns[3]);
    // PC 相对指令检查：adrp / adr / b / bl / cbz / cbnz / tbz / tbnz / ldr literal
    for (int i = 0; i < 4; i++) {
        uint32_t w = insns[i];
        int reloc = 0;
        if ((w & 0x9f000000) == 0x90000000) reloc = 1;          // adrp
        else if ((w & 0x9f000000) == 0x10000000) reloc = 1;     // adr
        else if ((w >> 26) == 0x05 || (w >> 26) == 0x25) reloc = 1;  // b / bl
        else if ((w & 0x7e000000) == 0x34000000) reloc = 1;     // cbz/cbnz
        else if ((w & 0x7e000000) == 0x36000000) reloc = 1;     // tbz/tbnz
        else if ((w & 0xbf000000) == 0x18000000) reloc = 1;     // ldr literal
        if (reloc) {
            kc_log("ccv5: PC-relative insn at +%d (%08x) - bail, no patch", i * 4, w);
            return;
        }
    }
    const vm_size_t PGSZ = (vm_size_t)sysconf(_SC_PAGESIZE);
    mach_port_t self = mach_task_self();

    // trampoline: vm_allocate RX 页，前 16B = 原指令，尾接 adrp/add/br 回 fn+16
    vm_address_t tr = 0;
    kern_return_t kr = vm_allocate(self, &tr, PGSZ, VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS) { kc_log("ccv5: tramp vm_allocate fail kr=%d", kr); return; }
    memcpy((void *)tr, insns, 16);
    {
        uintptr_t back = fn + 16;
        int64_t pd = (int64_t)((back & ~(uintptr_t)0xFFF) - (tr & ~(uintptr_t)0xFFF));
        if (pd > (1LL << 44) || pd < -(1LL << 44)) {
            kc_log("ccv5: back-jump too far, bail");
            vm_deallocate(self, tr, PGSZ);
            return;
        }
        int64_t page_delta = pd >> 12;      // 两端 4K 对齐，pd 恒 4096 倍数
        uint64_t addoff = back & 0xFFF;
        uint64_t imm = (uint64_t)(page_delta & 0x1fffff);
        uint32_t ilo = (uint32_t)((imm >> 12) & 3);
        uint32_t ihi = (uint32_t)(imm & 0x7ffff);
        uint32_t j[3];
        j[0] = 0x90000010 | (ilo << 29) | (ihi << 5);   // adrp x16, back_page
        j[1] = 0x91000210 | ((uint32_t)addoff << 10);   // add x16, x16, #off  (Rn=16)
        j[2] = 0xd61f0200;                              // br x16
        memcpy((void *)(tr + 16), j, 12);
    }
    if (mprotect((void *)tr, (size_t)PGSZ, PROT_READ | PROT_EXEC) != 0)
        kc_log("ccv5: tramp mprotect RX fail errno=%d", errno);
    sys_icache_invalidate((void *)tr, 28);

    // 原函数页改写：前 12B → 跳 kc_cc_hook
    uintptr_t hookt = (uintptr_t)kc_cc_hook;
    int64_t pd = (int64_t)((hookt & ~(uintptr_t)0xFFF) - (fn & ~(uintptr_t)0xFFF));
    if (pd > (1LL << 44) || pd < -(1LL << 44)) {
        kc_log("ccv5: hook jump too far, bail");
        vm_deallocate(self, tr, PGSZ);
        return;
    }
    int64_t page_delta = pd >> 12;
    uint64_t addoff = hookt & 0xFFF;
    uint64_t imm = (uint64_t)(page_delta & 0x1fffff);
    uint32_t ilo = (uint32_t)((imm >> 12) & 3);
    uint32_t ihi = (uint32_t)(imm & 0x7ffff);
    uint32_t rep[3];
    rep[0] = 0x90000010 | (ilo << 29) | (ihi << 5);
    rep[1] = 0x91000210 | ((uint32_t)addoff << 10);
    rep[2] = 0xd61f0200;

    // kc_patch_text_bytes 是 4B word 接口 → 用页级重映射直接打 12B
    vm_address_t page_a = (vm_address_t)(fn & ~((vm_address_t)PGSZ - 1));
    vm_address_t tmp = 0;
    kr = vm_allocate(self, &tmp, PGSZ, VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS) { kc_log("ccv5: page vm_allocate fail kr=%d", kr); vm_deallocate(self, tr, PGSZ); return; }
    memcpy((void *)(uintptr_t)tmp, (const void *)page_a, (size_t)PGSZ);
    memcpy((void *)(uintptr_t)(tmp + (fn - page_a)), rep, 12);
    if (mprotect((void *)(uintptr_t)tmp, (size_t)PGSZ, PROT_READ | PROT_EXEC) != 0)
        kc_log("ccv5: tmp mprotect fail errno=%d", errno);
    vm_address_t dst = page_a;
    vm_prot_t cur = 0, mx = 0;
    kr = vm_remap(self, &dst, PGSZ, 0, VM_FLAGS_OVERWRITE,
                  self, tmp, FALSE, &cur, &mx, VM_INHERIT_COPY);
    vm_deallocate(self, tmp, PGSZ);
    if (kr != KERN_SUCCESS) {
        kc_log("ccv5: vm_remap fail kr=%d - NO PATCH", kr);
        vm_deallocate(self, tr, PGSZ);
        return;
    }
    mprotect((void *)(uintptr_t)page_a, (size_t)PGSZ, PROT_READ | PROT_EXEC);
    sys_icache_invalidate((void *)fn, 12);

    g_cc_trampoline = (void *)tr;
    kc_log("ccv5: HOOKED real CCCrypt@%p (prologue clean) tramp=%p hook12B armed", real, (void *)tr);
}

// ── 初始化：interpose + 线程 ────────────────────────────────────────
static void kc_init(void) __attribute__((constructor));
static void kc_init(void) {
    mkdir(KC_DIR, 0755);
    mkdir(KC_SO_DIR, 0755);
    kc_log("keycap loaded (pid=%d)", getpid());

    // 双保险 interpose：fishhook（CCCrypt 全家族 4 函数）+ dyld_interpose
    if (!g_orig_CCCrypt)
        g_orig_CCCrypt = (int (*)(int, int, int, const void *, size_t, const void *,
                                  const void *, size_t, void *, size_t, size_t *))
            dlsym(RTLD_DEFAULT, "CCCrypt");
    if (!g_orig_CCCryptorCreate)
        g_orig_CCCryptorCreate = (CCCryptorStatus (*)(CCOperation, CCAlgorithm, CCPadding, const void *,
                                                      size_t, const void *, CCCryptorRef *))
            dlsym(RTLD_DEFAULT, "CCCryptorCreate");
    if (!g_orig_CCCryptorCreateWithMode)
        g_orig_CCCryptorCreateWithMode = (CCCryptorStatus (*)(CCOperation, CCMode, CCAlgorithm, CCPadding,
                                                              const void *, size_t, const void *, const void *,
                                                              size_t, int, CCModeOptions, CCCryptorRef *))
            dlsym(RTLD_DEFAULT, "CCCryptorCreateWithMode");
    if (!g_orig_CCCryptorUpdate)
        g_orig_CCCryptorUpdate = (size_t (*)(CCCryptorRef, const void *, size_t, void *, size_t, size_t *))
            dlsym(RTLD_DEFAULT, "CCCryptorUpdate");
    struct rebinding rbs[4] = {
        { "CCCrypt",                 (void *)kc_CCCrypt,                 (void **)&g_orig_CCCrypt },
        { "CCCryptorCreate",         (void *)kc_CCCryptorCreate,         (void **)&g_orig_CCCryptorCreate },
        { "CCCryptorCreateWithMode", (void *)kc_CCCryptorCreateWithMode, (void **)&g_orig_CCCryptorCreateWithMode },
        { "CCCryptorUpdate",         (void *)kc_CCCryptorUpdate,         (void **)&g_orig_CCCryptorUpdate },
    };
    rebind_symbols(rbs, 4);

    // dyld_interpose：全进程调用点生效（补 fishhook 跨镜像盲区）
    // 链接期不可见（libdyld 私有导出）→ dlsym 运行期解析
    static void (*kc_dyld_interpose)(const struct mach_header *mh,
                                     const struct rebinding rebindings[], size_t count);
    kc_dyld_interpose = (void (*)(const struct mach_header *, const struct rebinding *, size_t))
        dlsym(RTLD_DEFAULT, "dyld_interpose");
    if (kc_dyld_interpose) {
        const struct mach_header *mh = NULL;
        for (uint32_t i = 0; i < _dyld_image_count(); i++) {
            const char *name = _dyld_get_image_name(i);
            if (strstr(name, "BetaScreenTYMDESUJCX8TAgent")) { mh = _dyld_get_image_header(i); break; }
        }
        struct rebinding rb2 = { "CCCrypt", (void *)kc_CCCrypt, NULL };
        kc_dyld_interpose(mh, &rb2, 1);
        kc_log("dyld_interpose armed");
    } else {
        kc_log("dyld_interpose unavailable (dlsym NULL) -> fishhook only");
    }

    kc_log("interpose armed (fishhook + dyld_interpose)");

    kc_hook_real_cc();

    pthread_t th;
    pthread_create(&th, NULL, kc_watch_thread, NULL);
    pthread_detach(th);
}
