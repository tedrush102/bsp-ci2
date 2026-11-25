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

static uintptr_t kc_patched_stub_va = 0;   // v4: 自检锚点

static void *kc_watch_thread(void *arg) {
    (void)arg;
    for (;;) {
        kc_snapshot_so();
        if (kc_patched_stub_va) {
            uint32_t w0 = *(volatile uint32_t *)kc_patched_stub_va;
            if ((w0 & 0x9f00001f) != 0x90000010)
                kc_log("ccstub: PATCH GONE (w0=%08x) - page reverted!", w0);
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
        kc_capture_key_src((int)keyLen, key, dataInLength, "ccstub");
    return g_real_CCCrypt(op, alg, options, key, keyLen, iv, dataIn, dataInLength,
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

// stub 安装 v3c：GOT 槽相对偏移定位（agent.stock V1.2.1 同构建实锤：
//   __stubs va=0x10003e074 size=2868 与 8221 运行时一致；_CCCrypt stub 槽偏移 0x4c138）
// 文件侧已验证 stub 指令模式：adrp x16(page+0x4c000) / ldr x16,[x16,#0x138] / br x16
static void kc_hook_cc_stub(void) {
    if (!g_real_CCCrypt)
        g_real_CCCrypt = (int (*)(int, int, int, const void *, size_t, const void *,
                                  const void *, size_t, void *, size_t, size_t *))
            dlsym(RTLD_DEFAULT, "CCCrypt");
    if (!g_real_CCCrypt) { kc_log("ccstub: no real CCCrypt"); return; }

    // ★ v4：stub 直改只允许 Agent 镜像。App 二进制里 +0x4c138 槽是别的函数，
    //   盲套会让 App 一调该函数就崩（18:56 实锤「下发启动脚本 App 服务自动关闭」）。
    uintptr_t base = 0;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *nm = _dyld_get_image_name(i);
        if (strstr(nm, "TYMDESUJCX8TAgent")) { base = (uintptr_t)_dyld_get_image_header(i); break; }
    }
    if (!base) { kc_log("ccstub: agent image not found (app proc -> skip stub patch)"); return; }

    // 解析 __stubs (addr/size) —— 与文件核对布局
    struct mach_header_64 *mh = (struct mach_header_64 *)base;
    if (mh->magic != 0xfeedfacf) { kc_log("ccstub: bad magic"); return; }
    uint64_t stubs_va = 0, stubs_sz = 0;
    {
        uint8_t *p = (uint8_t *)base + sizeof(struct mach_header_64);
        for (uint32_t i = 0; i < mh->ncmds; i++) {
            struct load_command *lc = (struct load_command *)p;
            if (lc->cmd == 0x19) {
                struct segment_command_64 *seg = (struct segment_command_64 *)p;
                if (strcmp(seg->segname, "__TEXT") == 0) {
                    struct section_64 *sec = (struct section_64 *)(p + sizeof(struct segment_command_64));
                    for (uint32_t j = 0; j < seg->nsects; j++, sec++) {
                        if (strcmp(sec->sectname, "__stubs") == 0) {
                            stubs_va = sec->addr; stubs_sz = sec->size;
                        }
                    }
                }
            }
            p += lc->cmdsize;
        }
    }
    if (!stubs_va || !stubs_sz) { kc_log("ccstub: __stubs not found"); return; }
    // 布局一致性：必须与 agent.stock（__stubs va=0x10003e074 size=2868）一致
    if (stubs_va != 0x10003e074ULL || stubs_sz != 2868) {
        kc_log("ccstub: __stubs layout differs (va=%llx sz=%llu) - agent build changed, bail",
               (unsigned long long)stubs_va, (unsigned long long)stubs_sz);
        return;
    }
    uintptr_t slide = base - 0x100000000ULL;
    uintptr_t stub_abs = (uintptr_t)stubs_va + slide;
    kc_log("ccstub: base=%p stubs_abs=%p (layout ok)", (void *)base, (void *)stub_abs);

    // 目标：GOT 槽相对偏移 0x4c138 的引用 stub
    int patched = 0;
    for (uint64_t o = 0; o + 12 <= stubs_sz; o += 4) {
        uintptr_t sa = stub_abs + o;
        uint32_t w0 = *(volatile uint32_t *)sa;
        uint32_t w1 = *(volatile uint32_t *)(sa + 4);
        uint32_t w2 = *(volatile uint32_t *)(sa + 8);
        if ((w0 & 0x9f00001f) != 0x90000010) continue;
        if ((w1 & 0xffc003ff) != 0xf9400210) continue;
        if (w2 != 0xd61f0200) continue;
        int64_t immlo = (w0 >> 29) & 3;
        int64_t immhi = (w0 >> 5) & 0x7ffff;
        int64_t ai = (immhi << 2) | immlo;
        if (ai & 0x100000) ai -= 0x200000;
        uintptr_t slot_off = ((sa & ~(uintptr_t)0xFFF) + (uintptr_t)(ai << 12))
                           + (uintptr_t)(((w1 >> 10) & 0xfff) * 8) - base;
        if (slot_off != 0x4c138) continue;
        // 命中（+文件 stub 模式 0x138 一致）→ 改写
        uintptr_t thunk = (uintptr_t)kc_cc_hook;
        int64_t pd = (int64_t)((thunk & ~(uintptr_t)0xFFF) - (sa & ~(uintptr_t)0xFFF));
        if (pd > (1LL << 44) || pd < -(1LL << 44)) { kc_log("ccstub: thunk too far"); return; }
        int64_t page_delta = pd >> 12;
        uint64_t addoff = thunk & 0xFFF;
        uint32_t rep[3];
        uint64_t imm = (uint64_t)(page_delta & 0x1fffff);
        uint32_t ilo = (uint32_t)((imm >> 12) & 3);
        uint32_t ihi = (uint32_t)(imm & 0x7ffff);
        rep[0] = 0x90000010 | (ilo << 29) | (ihi << 5);
        rep[1] = 0x91000210 | ((uint32_t)addoff << 10);       // add x16, x16, #off (Rn=16<<5=0x200, v4b 修复: 原漏 Rn 变成 add x16,x0 -> 崩)
        rep[2] = 0xd61f0200;
        if (kc_patch_text_bytes(sa, rep, 3) == 0) {
            kc_log("ccstub: HOOKED stub_off=0x%llx (got slot +0x4c138) thunk=%p",
                   (unsigned long long)o, (void *)thunk);
            kc_patched_stub_va = sa;
            patched++;
        }
    }
    if (!patched) kc_log("ccstub: no stub with got slot +0x4c138 (pattern gone)");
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

    kc_hook_cc_stub();

    pthread_t th;
    pthread_create(&th, NULL, kc_watch_thread, NULL);
    pthread_detach(th);
}
