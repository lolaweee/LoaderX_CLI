// LoaderX — file-patch injector, arsitektur sama dengan loader sebelumnya.
// Bagian yang identik: MCM + metadata-plist scan, sandbox extension activation,
// journal + restore, auto-patch watcher, pak builder ber-enkripsi.
// Bagian yang berbeda: SEMUA target (bundle id, path relatif, payload) datang
// dari config.json — tidak ada path yang di-hardcode.
// Bagian kernel: pluggable. dlopen "KExploit.framework/KExploit" atau
// "/usr/lib/libkexploit.dylib"; kalau ada, dipakai; kalau tidak, loader tetap
// jalan untuk container yang boleh diakses.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <CommonCrypto/CommonDigest.h>
#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonHMAC.h>

#define LOG(fmt, ...) NSLog((@"[LoaderX] " fmt), ##__VA_ARGS__)

static NSString * const kWorkspaceDir = @"LoaderX";
static NSString * const kConfigFile   = @"config.json";
static NSString * const kJournalFile  = @"journal.json";

// ============================================================ konfigurasi
@interface LXFileRule : NSObject
@property NSString *rel;        // path relatif terhadap Data container
@property NSString *payload;    // nama file di <workspace>/payloads/
@property NSString *sha256;     // opsional, verifikasi sebelum tulis
@end
@implementation LXFileRule @end

@interface LXTarget : NSObject
@property NSString *ident;      // id internal
@property NSString *display;    // nama tampil
@property NSString *bundle;     // bundle id
@property NSArray<LXFileRule *> *files;
@end
@implementation LXTarget @end

@interface LXConfig : NSObject
@property NSString *loaderName;
@property NSArray<LXTarget *> *targets;
@end
@implementation LXConfig @end

static NSString *lx_docs(void) {
    return NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
}
static NSString *lx_ws(void) {
    NSString *d = [lx_docs() stringByAppendingPathComponent:kWorkspaceDir];
    [NSFileManager.defaultManager createDirectoryAtPath:d withIntermediateDirectories:YES attributes:nil error:NULL];
    return d;
}

// config bawaan — dibuat otomatis kalau belum ada
static NSString *lx_default_config_json(void) {
    NSDictionary *d = @{
        @"loader_name": @"LOADERX",
        @"targets": @[@{
            @"id": @"df",
            @"display": @"DELTA FORCE (GARENA)",
            @"bundle": @"com.garena.game.df",
            @"files": @[@{
                @"rel": @"Documents/DeltaForce/Saved/Dolphin/1.203.37119.4401/Paks/1.203.37119.4401.555_IOS_37674_P.pak",
                @"payload": @"1.203.37119.4401.555_IOS_37674_P.pak",
                @"sha256": @""
            }]
        }]
    };
    NSData *j = [NSJSONSerialization dataWithJSONObject:d
                                                options:NSJSONWritingPrettyPrinted
                                                  error:NULL];
    return [[NSString alloc] initWithData:j encoding:NSUTF8StringEncoding];
}

static void lx_ensure_default_config(void) {
    NSString *p = [lx_ws() stringByAppendingPathComponent:kConfigFile];
    if ([NSFileManager.defaultManager fileExistsAtPath:p]) return;
    NSString *j = lx_default_config_json();
    [j writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    // folder payloads
    NSString *pd = [lx_ws() stringByAppendingPathComponent:@"payloads"];
    [NSFileManager.defaultManager createDirectoryAtPath:pd withIntermediateDirectories:YES
                                             attributes:nil error:NULL];
    LOG(@"config bawaan dibuat: %@", p);
}

static LXConfig *lx_load_config(void) {
    lx_ensure_default_config();
    NSString *p = [lx_ws() stringByAppendingPathComponent:kConfigFile];
    NSData *raw = [NSData dataWithContentsOfFile:p];
    if (!raw) { LOG(@"config tidak ada di %@", p); return nil; }
    NSDictionary *j = [NSJSONSerialization JSONObjectWithData:raw options:0 error:NULL];
    if (![j isKindOfClass:NSDictionary.class]) { LOG(@"config bukan JSON object"); return nil; }

    LXConfig *c = [LXConfig new];
    c.loaderName = j[@"loader_name"] ?: @"LoaderX";
    NSMutableArray *ts = [NSMutableArray array];
    for (NSDictionary *t in j[@"targets"]) {
        if (![t isKindOfClass:NSDictionary.class]) continue;
        LXTarget *tg = [LXTarget new];
        tg.ident   = t[@"id"] ?: @"";
        tg.display = t[@"display"] ?: tg.ident;
        tg.bundle  = t[@"bundle"] ?: @"";
        NSMutableArray *rs = [NSMutableArray array];
        for (NSDictionary *f in t[@"files"]) {
            if (![f isKindOfClass:NSDictionary.class]) continue;
            LXFileRule *r = [LXFileRule new];
            r.rel     = f[@"rel"] ?: @"";
            r.payload = f[@"payload"] ?: @"";
            r.sha256  = f[@"sha256"] ?: @"";
            if (r.rel.length) [rs addObject:r];
        }
        tg.files = rs;
        if (tg.bundle.length && rs.count) [ts addObject:tg];
    }
    c.targets = ts;
    LOG(@"config: %lu target", (unsigned long)ts.count);
    return c;
}

// ============================================================ licensing (keyguard)
// Server menandatangani setiap respons: ECDSA P-256 atas "${X-Timestamp}.${body}".
// Public key di bawah adalah pasangan dari SIGNING_PRIVATE_KEY_JWK di worker.
// Kalau tanda tangan tidak valid → app berhenti (fail closed).

#import <Security/Security.h>

static NSString * const kLicenseURL   = @"https://keyguard-worker.rafaszmotenzy.workers.dev";
static NSString * const kPubKeyB64    = @"BKxeNBgrefdnCN14qYnXxHB+n+5YJ83n0l8TQktIZlPxzuAeX/CFfzH2BU0H86nO+vBBQ9RxWyuZ0oI44m7+Agc=";
static NSString * const kKeychainSvc  = @"com.hexsa.loaderx.license";
static NSString * const kKeychainAcct = @"token";

typedef NS_ENUM(NSInteger, LXLicenseState) {
    LXLicenseUnknown = 0,
    LXLicenseValid,
    LXLicenseInvalid,
    LXLicenseExpired,
    LXLicenseNetwork,
    LXLicenseTampered,
};

static NSString *lx_device_id(void) {
    NSString *v = UIDevice.currentDevice.identifierForVendor.UUIDString;
    return v.length ? v : @"unknown-device";
}

// ---- keychain
static void lx_kc_set(NSString *key, NSString *val) {
    NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                         (__bridge id)kSecAttrService: kKeychainSvc,
                         (__bridge id)kSecAttrAccount: key };
    SecItemDelete((__bridge CFDictionaryRef)q);
    if (!val) return;
    NSMutableDictionary *i = [q mutableCopy];
    i[(__bridge id)kSecValueData] = [val dataUsingEncoding:NSUTF8StringEncoding];
    i[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlock;
    SecItemAdd((__bridge CFDictionaryRef)i, NULL);
}
static NSString *lx_kc_get(NSString *key) {
    NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                         (__bridge id)kSecAttrService: kKeychainSvc,
                         (__bridge id)kSecAttrAccount: key,
                         (__bridge id)kSecReturnData: @YES,
                         (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne };
    CFTypeRef out = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &out) != errSecSuccess) return nil;
    NSData *d = (__bridge_transfer NSData *)out;
    return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
}

// ---- base64 / DER helpers
static NSData *lx_b64dec(NSString *s) {
    return [[NSData alloc] initWithBase64EncodedString:s
        options:NSDataBase64DecodingIgnoreUnknownCharacters];
}

// ubah DER (SEQUENCE{INTEGER r, INTEGER s}) ke raw 64 byte P1363 yang dipakai CryptoKit
static NSData *lx_der_to_p1363(NSData *der) {
    const uint8_t *p = der.bytes; NSUInteger n = der.length, i = 0;
    if (n < 8 || p[i++] != 0x30) return nil;
    if (p[i] & 0x80) i += 1 + (p[i] & 0x7f); else i += 1;
    if (i >= n || p[i++] != 0x02) return nil;
    NSUInteger lr = p[i++]; if (i + lr > n) return nil;
    const uint8_t *r = p + i; i += lr;
    if (i >= n || p[i++] != 0x02) return nil;
    NSUInteger ls = p[i++]; if (i + ls > n) return nil;
    const uint8_t *s = p + i;

    uint8_t out[64] = {0};
    NSUInteger ro = (lr > 32) ? lr - 32 : 0, so = (ls > 32) ? ls - 32 : 0;
    NSUInteger rl = lr - ro, sl = ls - so;
    if (rl > 32 || sl > 32) return nil;
    memcpy(out + (32 - rl), r + ro, rl);
    memcpy(out + 32 + (32 - sl), s + so, sl);
    return [NSData dataWithBytes:out length:64];
}

// verifikasi ECDSA P-256 (SHA-256) dengan public key tertanam
static BOOL lx_verify_sig(NSString *timestamp, NSData *body, NSString *sigB64) {
    NSData *x963 = lx_b64dec(kPubKeyB64);
    if (x963.length != 65 || ((const uint8_t *)x963.bytes)[0] != 0x04) return NO;
    NSData *der = lx_b64dec(sigB64);
    NSData *raw = lx_der_to_p1363(der);
    if (!raw) return NO;

    NSMutableData *msg = [NSMutableData data];
    [msg appendData:[timestamp dataUsingEncoding:NSUTF8StringEncoding]];
    [msg appendBytes:"." length:1];
    [msg appendData:body];

    NSDictionary *attrs = @{
        (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
        (__bridge id)kSecAttrKeyClass: (__bridge id)kSecAttrKeyClassPublic,
        (__bridge id)kSecAttrKeySizeInBits: @256,
    };
    CFErrorRef err = NULL;
    SecKeyRef pk = SecKeyCreateWithData((__bridge CFDataRef)x963,
                                        (__bridge CFDictionaryRef)attrs, &err);
    if (!pk) { if (err) CFRelease(err); return NO; }

    BOOL ok = NO;
    if (@available(iOS 10.0, *)) {
        SecKeyAlgorithm alg = kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
        ok = SecKeyVerifySignature(pk, alg, (__bridge CFDataRef)msg,
                                   (__bridge CFDataRef)der, &err);
    }
    CFRelease(pk);
    if (err) CFRelease(err);
    return ok;
}

// ---- grace period: izinkan offline sebentar setelah verifikasi terakhir sukses
static NSString * const kGraceKey = @"grace_until";

static void lx_grace_stamp(void) {
    NSTimeInterval until = [[NSDate date] timeIntervalSince1970] + 48 * 3600;
    lx_kc_set(kGraceKey, [NSString stringWithFormat:@"%.0f", until]);
}
static BOOL lx_grace_ok(void) {
    NSString *v = lx_kc_get(kGraceKey);
    if (!v.length) return NO;
    return [[NSDate date] timeIntervalSince1970] < v.doubleValue;
}
static void lx_grace_clear(void) { lx_kc_set(kGraceKey, nil); }

// ---- validasi ke server
static LXLicenseState lx_validate(NSString *key, NSDictionary **outInfo, NSString **outMsg) {
    if (!key.length) { if (outMsg) *outMsg = @"key kosong"; return LXLicenseInvalid; }

    NSURL *u = [NSURL URLWithString:[kLicenseURL stringByAppendingString:@"/api/validate"]];
    NSMutableURLRequest *rq = [NSMutableURLRequest requestWithURL:u];
    rq.HTTPMethod = @"POST";
    rq.timeoutInterval = 20;
    [rq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSDictionary *body = @{ @"key": key,
                            @"device_id": lx_device_id(),
                            @"device_label": UIDevice.currentDevice.name ?: @"iOS" };
    rq.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];

    __block NSData *data = nil; __block NSHTTPURLResponse *resp = nil; __block NSError *err = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[NSURLSession.sharedSession dataTaskWithRequest:rq
        completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            data = d; resp = (NSHTTPURLResponse *)r; err = e;
            dispatch_semaphore_signal(sem);
        }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 25 * NSEC_PER_SEC));

    if (err || !data) { if (outMsg) *outMsg = @"tidak bisa menghubungi server"; return LXLicenseNetwork; }

    NSString *ts  = [resp valueForHTTPHeaderField:@"X-Timestamp"];
    NSString *sig = [resp valueForHTTPHeaderField:@"X-Signature"];
    if (!ts.length || !sig.length) {
        if (outMsg) *outMsg = @"respons tidak bertanda tangan";
        return LXLicenseTampered;
    }
    if (!lx_verify_sig(ts, data, sig)) {
        if (outMsg) *outMsg = @"tanda tangan tidak valid — server palsu?";
        return LXLicenseTampered;
    }

    NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if (![j isKindOfClass:NSDictionary.class]) {
        if (outMsg) *outMsg = @"respons bukan JSON";
        return LXLicenseTampered;
    }
    if (outInfo) *outInfo = j;

    if ([j[@"valid"] boolValue]) return LXLicenseValid;

    NSString *reason = j[@"reason"] ?: @"ditolak";
    if (outMsg) *outMsg = reason;
    if ([reason containsString:@"expire"]) return LXLicenseExpired;
    return LXLicenseInvalid;
}

// ============================================================ util
static BOOL lx_safe_rel(NSString *rel) {
    if (!rel.length) return NO;
    if ([rel isAbsolutePath]) return NO;
    if ([rel containsString:@".."]) return NO;
    if ([rel containsString:@"//"]) return NO;
    if (rel.length > 900) return NO;
    return YES;
}
static NSString *lx_sha256(NSData *d) {
    unsigned char out[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(d.bytes, (CC_LONG)d.length, out);
    NSMutableString *s = [NSMutableString stringWithCapacity:64];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [s appendFormat:@"%02x", out[i]];
    return s;
}

// ============================================================ journal
static NSString *lx_journal_path(void) { return [lx_ws() stringByAppendingPathComponent:kJournalFile]; }
static NSMutableDictionary *lx_journal(void) {
    NSData *d = [NSData dataWithContentsOfFile:lx_journal_path()];
    id j = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:NULL] : nil;
    return [j isKindOfClass:NSDictionary.class] ? [j mutableCopy] : [NSMutableDictionary dictionary];
}
static void lx_journal_save(NSDictionary *j) {
    NSData *d = [NSJSONSerialization dataWithJSONObject:j options:NSJSONWritingPrettyPrinted error:NULL];
    [d writeToFile:lx_journal_path() atomically:YES];
}

// ============================================================ kernel stage
// Kerjaan nyata ada di Frameworks/KExploit.framework/KExploit (modul terpisah).
// Loader cuma memanggil entry point-nya. Kalau modul tidak ada -> mode terbatas.
typedef int      (*lx_stage_fn)(void);
typedef uint64_t (*lx_u64_fn)(void);
typedef int      (*lx_ready_fn)(void);

static void *gKX = NULL;
static BOOL  gKXTried = NO;
static BOOL  gKernelReady = NO;

static BOOL lx_kernel_load(void) {
    if (gKXTried) return gKernelReady;
    gKXTried = YES;

    NSString *bp = NSBundle.mainBundle.bundlePath;
    NSArray *cands = @[
        [bp stringByAppendingPathComponent:@"Frameworks/KExploit.framework/KExploit"],
        [bp stringByAppendingPathComponent:@"Frameworks/libkexploit.dylib"],
        @"/var/jb/usr/lib/libkexploit.dylib",
    ];
    for (NSString *p in cands) {
        if (![[NSFileManager defaultManager] fileExistsAtPath:p]) continue;
        gKX = dlopen(p.fileSystemRepresentation, RTLD_NOW);
        if (gKX) { LOG(@"KExploit dimuat: %@", p); break; }
    }
    if (!gKX) {
        LOG(@"KExploit tidak ada di bundle — mode terbatas");
        return NO;
    }

    // entry point modul (nama di kexploit_stage.m)
    lx_stage_fn stage = (lx_stage_fn)dlsym(gKX, "loaderx_kernel_stage");
    if (stage) {
        int rc = stage();
        lx_ready_fn ready = (lx_ready_fn)dlsym(gKX, "loaderx_kernel_ready");
        gKernelReady = (rc == 0) && (!ready || ready());
        LOG(@"loaderx_kernel_stage rc=%d ready=%d", rc, gKernelReady);
        return gKernelReady;
    }

    // fallback: panggil simbol mentah kalau modul versi lain
    lx_stage_fn k = (lx_stage_fn)dlsym(gKX, "kexploit_opa334");
    lx_u64_fn ps  = (lx_u64_fn)dlsym(gKX, "proc_self");
    lx_stage_fn sx = (lx_stage_fn)dlsym(gKX, "sandbox_escape");
    if (k && ps && sx) {
        int rc = k();
        uint64_t proc = ps();
        int sb = proc ? sx() : -1;
        gKernelReady = (rc == 0);
        LOG(@"raw stage rc=%d proc=0x%llx sb=%d", rc, (unsigned long long)proc, sb);
        return gKernelReady;
    }
    LOG(@"entry point KExploit tidak dikenal");
    return NO;
}

// ============================================================ resolusi container
// Jalur A — scan metadata plist (butuh akses di luar sandbox)
static NSString *lx_resolve_via_plist(NSString *bundleID) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray<NSString *> *roots = @[
        @"/private/var/mobile/Containers/Data/Application",
        @"/var/mobile/Containers/Data/Application",
    ];
    for (NSString *root in roots) {
        NSArray *items = [fm contentsOfDirectoryAtPath:root error:NULL];
        if (!items.count) continue;
        for (NSString *uuid in items) {
            NSString *meta = [[root stringByAppendingPathComponent:uuid]
                                 stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
            NSDictionary *m = [NSDictionary dictionaryWithContentsOfFile:meta];
            if (![m isKindOfClass:NSDictionary.class]) continue;
            NSString *ident = m[@"MCMMetadataIdentifier"];
            if ([ident isEqualToString:bundleID]) {
                LOG(@"plist scan resolve %@ -> %@", bundleID, uuid);
                return [root stringByAppendingPathComponent:uuid];
            }
        }
    }
    return nil;
}

// Jalur B — MCM API (butuh entitlement / sandbox token)
typedef void *(*fn_q_create)(void);
typedef void (*fn_q_class)(void *, unsigned);
typedef void (*fn_q_ids)(void *, void *);
typedef void (*fn_q_part)(void *, unsigned);
typedef int  (*fn_q_flags)(void *, uint64_t);
typedef void *(*fn_q_result)(void *);
typedef void (*fn_q_free)(void *);
typedef void *(*fn_o_copy)(void *);
typedef const char *(*fn_o_path)(void *);
typedef void (*fn_o_free)(void *);
typedef int  (*fn_o_sbx)(void *, void **);

static NSString *lx_resolve_via_mcm(NSString *bundleID) {
    void *h = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_LAZY);
    if (!h) { LOG(@"MCM dlopen gagal: %s", dlerror()); return nil; }

    fn_q_create  qc = (fn_q_create)dlsym(h, "container_query_create");
    fn_q_class   qcl= (fn_q_class)dlsym(h, "container_query_set_class");
    fn_q_ids     qid= (fn_q_ids)dlsym(h, "container_query_set_identifiers");
    fn_q_part    qpt= (fn_q_part)dlsym(h, "container_query_operation_set_part");
    fn_q_flags   qfl= (fn_q_flags)dlsym(h, "container_query_operation_set_flags");
    fn_q_result  qrs= (fn_q_result)dlsym(h, "container_query_get_single_result");
    fn_q_free    qfr= (fn_q_free)dlsym(h, "container_query_free");
    fn_o_copy    ocp= (fn_o_copy)dlsym(h, "container_object_copy");
    fn_o_path    opt= (fn_o_path)dlsym(h, "container_object_get_path");
    fn_o_free    ofr= (fn_o_free)dlsym(h, "container_object_free");
    if (!qc || !qid || !qrs || !opt) { LOG(@"MCM simbol tidak lengkap"); return nil; }

    void *ids[2] = { (void *)bundleID.UTF8String, NULL };
    for (unsigned cls = 0; cls <= 3; cls++) {
        for (unsigned part = 0; part <= 2; part++) {
            void *q = qc();
            if (!q) continue;
            if (qcl) qcl(q, cls);
            qid(q, (void *)ids);
            if (qpt) qpt(q, part);
            if (qfl) qfl(q, 1ULL);
            void *res = qrs(q);
            if (res) {
                void *obj = ocp ? ocp(res) : NULL;
                if (obj) {
                    const char *p = opt(obj);
                    if (p && p[0] == '/') {
                        NSString *out = [NSString stringWithUTF8String:p];
                        if (ofr) ofr(obj);
                        qfr(q);
                        LOG(@"MCM resolve %@ -> %@ (cls=%u part=%u)", bundleID, out, cls, part);
                        return out;
                    }
                    if (ofr) ofr(obj);
                }
            }
            qfr(q);
        }
    }
    LOG(@"MCM gagal resolve %@", bundleID);
    return nil;
}

// ============================================================ container via MHA
// MobileContainerManager mempercayai CodeDirectory identifier sebagai kunci
// otorisasi. Dengan bundle id "com.apple.mobile.MobileHouseArrest", query
// class-2 + flags 0x900000000 mengembalikan container app lain, dan
// container_object_sandbox_extension_activate memberi R/W selama aktif.
// Referensi: 0xjohnnydev/MobileHouseArrest-PoC

#if __has_include(<xpc/xpc.h>)
#import <xpc/xpc.h>
#else
// SDK theos iPhoneOS16.5 tidak membawa header xpc; deklarasikan minimal.
typedef void *xpc_object_t;
extern xpc_object_t xpc_string_create(const char *string);
extern void xpc_release(xpc_object_t object);
#endif
#import <fcntl.h>

typedef void *lx_cquery_t;
typedef void *lx_cobject_t;

static void *lx_cm_lib(void) {
    static void *lib = NULL;
    static BOOL tried = NO;
    if (!tried) {
        tried = YES;
        lib = dlopen("/usr/lib/system/libsystem_containermanager.dylib",
                     RTLD_NOW | RTLD_LOCAL);
    }
    return lib;
}

static NSString *lx_mha_activate(NSString *bundleID, uint64_t flags) {
    void *lib = lx_cm_lib();
    if (!lib) return nil;

    lx_cquery_t  (*q_create)(void)                  = dlsym(lib, "container_query_create");
    void         (*q_class)(lx_cquery_t, uint64_t)   = dlsym(lib, "container_query_set_class");
    void         (*q_ids)(lx_cquery_t, xpc_object_t) = dlsym(lib, "container_query_set_identifiers");
    void         (*q_flags)(lx_cquery_t, uint64_t)   = dlsym(lib, "container_query_operation_set_flags");
    void         (*q_part)(lx_cquery_t, uint64_t)    = dlsym(lib, "container_query_operation_set_part");
    lx_cobject_t (*q_result)(lx_cquery_t)            = dlsym(lib, "container_query_get_single_result");
    void         (*q_free)(lx_cquery_t)              = dlsym(lib, "container_query_free");
    lx_cobject_t (*o_copy)(lx_cobject_t)             = dlsym(lib, "container_object_copy");
    const char * (*o_path)(lx_cobject_t)             = dlsym(lib, "container_object_get_path");
    char *       (*o_token)(lx_cobject_t)            = dlsym(lib, "container_copy_sandbox_token");
    bool         (*o_activate)(lx_cobject_t, bool)   = dlsym(lib, "container_object_sandbox_extension_activate");

    if (!q_create || !q_class || !q_ids || !q_flags || !q_result || !q_free ||
        !o_copy || !o_path || !o_token || !o_activate) {
        LOG(@"MCM: simbol tidak lengkap");
        return nil;
    }

    lx_cquery_t q = q_create();
    if (!q) return nil;
    q_class(q, 2);                       // 2 = app data container
    xpc_object_t ids = xpc_string_create(bundleID.UTF8String);
    q_ids(q, ids);
#if !OS_OBJECT_USE_OBJC
    xpc_release(ids);
#endif
    q_flags(q, flags);
    if (q_part) q_part(q, 0);

    lx_cobject_t borrowed = q_result(q);
    lx_cobject_t obj = borrowed ? o_copy(borrowed) : NULL;
    if (!obj) { q_free(q); return nil; }

    NSString *root = [NSString stringWithUTF8String:o_path(obj)];
    char *tok = o_token(obj);
    BOOL tokenOK = tok && tok[0] != '\0';
    if (tok) free(tok);
    BOOL ok = tokenOK && o_activate(obj, false);
    LOG(@"MHA %@ -> %@ flags=0x%llx token=%d active=%d",
        bundleID, root, (unsigned long long)flags, tokenOK, ok);
    q_free(q);

    if (!ok) return nil;
    // obj sengaja TIDAK di-free: extension hidup selama objek ada.
    static NSMutableArray *keep = nil;
    if (!keep) keep = [NSMutableArray array];
    [keep addObject:[NSValue valueWithPointer:obj]];
    return root;
}

static NSString *lx_container_for_bundle(NSString *bundleID) {
    static const uint64_t fs[3] = { 0x900000000ULL, 0x8100000000ULL, 0x0ULL };
    for (int i = 0; i < 3; i++) {
        NSString *p = lx_mha_activate(bundleID, fs[i]);
        if (p.length) return p;
    }
    return nil;
}

static NSString *lx_container(NSString *bundleID) {
    // 1) MobileHouseArrest — jalan di non-JB, memberi sandbox extension R/W
    NSString *mha = lx_container_for_bundle(bundleID);
    if (mha.length) { LOG(@"container via MHA: %@", mha); return mha; }
    // 2) scan metadata plist (butuh akses di luar sandbox)
    NSString *p = lx_resolve_via_plist(bundleID);
    if (p) { LOG(@"container via plist scan: %@", p); return p; }
    // 3) MCM polos
    NSString *m = lx_resolve_via_mcm(bundleID);
    if (m) LOG(@"container via MCM: %@", m);
    return m;
}

// ============================================================ patch / restore
// ---- dekripsi paket tertanam: pak.enc + kunci dari server
// format: "HXPK" | ver(1) | IV(12) | ciphertext | tag(16)
// HMAC-SHA256 manual (tidak bergantung CommonHMAC.h)
static NSData *lx_hmac_sha256(NSData *key, NSData *msg) {
    const size_t B = 64;
    uint8_t k[64] = {0};
    if (key.length > B) {
        unsigned char dg[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(key.bytes, (CC_LONG)key.length, dg);
        memcpy(k, dg, CC_SHA256_DIGEST_LENGTH);
    } else {
        memcpy(k, key.bytes, key.length);
    }
    uint8_t ipad[64], opad[64];
    for (size_t i = 0; i < B; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }

    CC_SHA256_CTX c;
    unsigned char inner[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Init(&c);
    CC_SHA256_Update(&c, ipad, (CC_LONG)B);
    CC_SHA256_Update(&c, msg.bytes, (CC_LONG)msg.length);
    CC_SHA256_Final(inner, &c);

    unsigned char outer[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Init(&c);
    CC_SHA256_Update(&c, opad, (CC_LONG)B);
    CC_SHA256_Update(&c, inner, CC_SHA256_DIGEST_LENGTH);
    CC_SHA256_Final(outer, &c);

    return [NSData dataWithBytes:outer length:CC_SHA256_DIGEST_LENGTH];
}

// format: "HXPK" | ver(1)=2 | IV(16) | ciphertext | HMAC-SHA256(32)
// AES-256-CBC + HMAC (encrypt-then-MAC). Tidak bergantung pada API private.
static NSData *lx_decrypt_bundle_pak(NSData *enc, NSData *key) {
    if (enc.length < 4 + 1 + 16 + 32 || key.length != 32) return nil;
    const uint8_t *p = enc.bytes;
    if (memcmp(p, "HXPK", 4) != 0) { LOG(@"pak.enc: magic salah"); return nil; }
    if (p[4] != 2) { LOG(@"pak.enc: versi %u tidak didukung", p[4]); return nil; }

    NSData *iv  = [enc subdataWithRange:NSMakeRange(5, 16)];
    NSUInteger ctLen = enc.length - 5 - 16 - 32;
    NSData *ct  = [enc subdataWithRange:NSMakeRange(21, ctLen)];
    NSData *mac = [enc subdataWithRange:NSMakeRange(enc.length - 32, 32)];

    // 1) verifikasi HMAC dulu (encrypt-then-MAC)
    NSMutableData *macKeyInput = [NSMutableData dataWithData:key];
    [macKeyInput appendBytes:"mac" length:3];
    NSData *macKey = nil;
    {
        unsigned char dg[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(macKeyInput.bytes, (CC_LONG)macKeyInput.length, dg);
        macKey = [NSData dataWithBytes:dg length:CC_SHA256_DIGEST_LENGTH];
    }
    NSMutableData *macData = [NSMutableData dataWithData:iv];
    [macData appendData:ct];
    NSData *expect = lx_hmac_sha256(macKey, macData);
    if (![expect isEqualToData:mac]) {
        LOG(@"pak.enc: MAC tidak cocok — berkas rusak atau kunci salah");
        return nil;
    }

    // 2) dekripsi
    size_t outLen = ctLen + kCCBlockSizeAES128;
    NSMutableData *out = [NSMutableData dataWithLength:outLen];
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                 key.bytes, key.length,
                                 iv.bytes,
                                 ct.bytes, ct.length,
                                 out.mutableBytes, out.length, &moved);
    if (st != kCCSuccess) { LOG(@"AES-CBC gagal: %d", (int)st); return nil; }
    LOG(@"paket didekripsi: %zu byte", moved);
    return [out subdataWithRange:NSMakeRange(0, moved)];
}

// kunci paket dari server (butuh lisensi valid)
static NSData *lx_fetch_pak_key(NSString *licKey) {
    if (!licKey.length) return nil;
    NSURL *u = [NSURL URLWithString:[kLicenseURL stringByAppendingString:@"/api/package"]];
    NSMutableURLRequest *rq = [NSMutableURLRequest requestWithURL:u];
    rq.HTTPMethod = @"POST";
    rq.timeoutInterval = 25;
    [rq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSDictionary *body = @{ @"key": licKey, @"device_id": lx_device_id(),
                            @"package_id": @"df" };
    rq.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];

    __block NSData *data = nil; __block NSHTTPURLResponse *resp = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[NSURLSession.sharedSession dataTaskWithRequest:rq
        completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            data = d; resp = (NSHTTPURLResponse *)r;
            dispatch_semaphore_signal(sem);
        }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
    if (!data) { LOG(@"pak: server tidak menjawab"); return nil; }

    NSString *ts = [resp valueForHTTPHeaderField:@"X-Timestamp"];
    NSString *sg = [resp valueForHTTPHeaderField:@"X-Signature"];
    if (!ts.length || !sg.length || !lx_verify_sig(ts, data, sg)) {
        LOG(@"pak: tanda tangan respons tidak sah");
        return nil;
    }
    NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if (![j[@"valid"] boolValue]) {
        LOG(@"pak: server menolak (%@)", j[@"reason"]);
        return nil;
    }
    NSString *b64 = j[@"pak_key"];
    if (!b64.length) { LOG(@"pak: pak_key kosong"); return nil; }
    return lx_b64dec(b64);
}

static NSDictionary *lx_apply(LXConfig *cfg) {
    NSMutableArray *log = [NSMutableArray array];
    NSMutableDictionary *j = lx_journal();
    NSFileManager *fm = NSFileManager.defaultManager;
    NSUInteger ok = 0, skip = 0, fail = 0;

    for (LXTarget *t in cfg.targets) {
        NSString *container = lx_container(t.bundle);
        if (!container) {
            [log addObject:[NSString stringWithFormat:@"✕ %@ — container tidak bisa di-resolve", t.display]];
            skip++; continue;
        }
        for (LXFileRule *r in t.files) {
            if (!lx_safe_rel(r.rel)) { [log addObject:[NSString stringWithFormat:@"✕ path tidak aman: %@", r.rel]]; fail++; continue; }

            // payload berasal dari pak.enc yang tertanam, didekripsi dengan
            // kunci dari server. Tidak ada plaintext di disk.
            NSData *payload = nil;
            NSString *bundled = [NSBundle.mainBundle.bundlePath
                                 stringByAppendingPathComponent:@"pak.enc"];
            NSData *enc = [NSData dataWithContentsOfFile:bundled];
            if (enc.length) {
                NSString *licKey = lx_kc_get(kKeychainAcct);
                NSData *pk = lx_fetch_pak_key(licKey);
                if (pk) {
                    payload = lx_decrypt_bundle_pak(enc, pk);
                    if (payload) {
                        [log addObject:[NSString stringWithFormat:@"∎ paket didekripsi (%lu byte)",
                                        (unsigned long)payload.length]];
                    } else {
                        [log addObject:@"✕ dekripsi paket gagal"];
                    }
                } else {
                    [log addObject:@"✕ kunci paket tidak diperoleh"];
                }
            }
            if (!payload) {
                // fallback: file manual di payloads/ (kompatibilitas)
                NSString *src = [[lx_ws() stringByAppendingPathComponent:@"payloads"]
                                    stringByAppendingPathComponent:r.payload];
                payload = [NSData dataWithContentsOfFile:src];
            }
            if (!payload) { [log addObject:[NSString stringWithFormat:@"✕ payload hilang: %@", r.payload]]; fail++; continue; }

            if (r.sha256.length) {
                NSString *got = lx_sha256(payload);
                if (![got.lowercaseString isEqualToString:r.sha256.lowercaseString]) {
                    [log addObject:[NSString stringWithFormat:@"✕ sha256 mismatch: %@", r.rel.lastPathComponent]];
                    fail++; continue;
                }
            }

            NSString *dest = [container stringByAppendingPathComponent:r.rel];
            BOOL existed = [fm fileExistsAtPath:dest];
            if (j[dest]) {  // sudah pernah dipatch oleh paket ini
                [log addObject:[NSString stringWithFormat:@"○ sudah aktif: %@", r.rel.lastPathComponent]];
                skip++; continue;
            }

            if (existed) {
                NSString *bakDir = [lx_ws() stringByAppendingPathComponent:@"backup"];
                [fm createDirectoryAtPath:bakDir withIntermediateDirectories:YES attributes:nil error:NULL];
                NSString *bak = [bakDir stringByAppendingPathComponent:
                                 [NSString stringWithFormat:@"%08x_%@", arc4random(), r.rel.lastPathComponent]];
                if (![fm copyItemAtPath:dest toPath:bak error:NULL]) {
                    [log addObject:[NSString stringWithFormat:@"✕ backup gagal: %@", r.rel.lastPathComponent]];
                    fail++; continue;
                }
                j[dest] = @{ @"backup": bak, @"existed": @YES,
                             @"bundle": t.bundle, @"rel": r.rel };
            } else {
                [fm createDirectoryAtPath:[dest stringByDeletingLastPathComponent]
                       withIntermediateDirectories:YES attributes:nil error:NULL];
                j[dest] = @{ @"existed": @NO,
                             @"bundle": t.bundle, @"rel": r.rel };
            }
            lx_journal_save(j);

            NSError *err = nil;
            if ([payload writeToFile:dest options:NSDataWritingAtomic error:&err]) {
                [log addObject:[NSString stringWithFormat:@"✔ %@ → %@", t.display, r.rel.lastPathComponent]];
                ok++;
            } else {
                [log addObject:[NSString stringWithFormat:@"✕ tulis gagal %@: %@", r.rel.lastPathComponent, err.localizedDescription]];
                fail++;
            }
        }
    }
    [log insertObject:[NSString stringWithFormat:@"PATCHED %lu · dilewati %lu · gagal %lu", (unsigned long)ok, (unsigned long)skip, (unsigned long)fail] atIndex:0];
    return @{ @"log": log, @"ok": @(ok), @"fail": @(fail) };
}

static NSDictionary *lx_restore(void) {
    NSMutableArray *log = [NSMutableArray array];
    NSMutableDictionary *j = lx_journal();
    NSFileManager *fm = NSFileManager.defaultManager;
    NSUInteger n = 0;

    // sandbox extension mati setelah app di-background / restart.
    // Aktifkan ulang untuk setiap bundle yang tercatat SEBELUM menyentuh file.
    NSMutableDictionary<NSString *, NSString *> *containers = [NSMutableDictionary dictionary];
    for (NSString *dest in j.allKeys) {
        NSString *bundle = j[dest][@"bundle"];
        if (!bundle.length || containers[bundle]) continue;
        NSString *c = lx_container(bundle);
        if (c) {
            containers[bundle] = c;
            [log addObject:[NSString stringWithFormat:@"🔓 akses ulang: %@", bundle]];
        } else {
            containers[bundle] = @"";
            [log addObject:[NSString stringWithFormat:@"✕ tidak bisa akses: %@", bundle]];
        }
    }

    for (NSString *dest in j.allKeys) {
        NSDictionary *e = j[dest];
        if (![e isKindOfClass:NSDictionary.class]) continue;

        // path tersimpan berisi UUID container lama — bisa berubah / tidak valid
        // lagi setelah app di-background. Bangun ulang dari container segar.
        NSString *bundle = e[@"bundle"];
        NSString *rel    = e[@"rel"];
        NSString *actual = dest;
        if (bundle.length && rel.length) {
            NSString *c = containers[bundle];
            if (c.length) actual = [c stringByAppendingPathComponent:rel];
        }

        if ([e[@"existed"] boolValue]) {
            NSString *bak = e[@"backup"];
            if (bak && [fm fileExistsAtPath:bak]) {
                [fm removeItemAtPath:actual error:NULL];
                [[NSFileManager defaultManager] createDirectoryAtPath:[actual stringByDeletingLastPathComponent]
                                          withIntermediateDirectories:YES attributes:nil error:NULL];
                if ([fm copyItemAtPath:bak toPath:actual error:NULL]) {
                    [log addObject:[NSString stringWithFormat:@"↩ %@", actual.lastPathComponent]];
                    n++;
                } else {
                    [log addObject:[NSString stringWithFormat:@"✕ restore gagal %@ — %@",
                        actual.lastPathComponent, fm ? @"izin ditolak?" : @""]];
                }
            } else {
                [log addObject:[NSString stringWithFormat:@"⚠ backup hilang: %@", dest.lastPathComponent]];
            }
        } else {
            [fm removeItemAtPath:actual error:NULL];
            [log addObject:[NSString stringWithFormat:@"🗑 %@", actual.lastPathComponent]];
            n++;
        }
    }
    // journal hanya dihapus kalau SEMUA entri berhasil dipulihkan.
    // Kalau ada yang gagal, biarkan supaya bisa dicoba lagi.
    if (n >= j.count) {
        [fm removeItemAtPath:lx_journal_path() error:NULL];
        [log insertObject:[NSString stringWithFormat:@"RESTORED %lu file", (unsigned long)n] atIndex:0];
    } else {
        [log insertObject:[NSString stringWithFormat:@"RESTORED %lu dari %lu — sisa tetap di journal",
                          (unsigned long)n, (unsigned long)j.count] atIndex:0];
    }
    return @{ @"log": log, @"ok": @(n) };
}

static BOOL lx_is_patched(void) { return lx_journal().count > 0; }

// ============================================================ auto-patch watcher
static BOOL gAuto = NO;
static NSTimer *gWatch = nil;

static void lx_auto_tick(void) {
    if (!gAuto) return;
    LXConfig *cfg = lx_load_config();
    if (!cfg) return;
    // kalau game jalan dan belum dipatch, coba apply
    for (LXTarget *t in cfg.targets) {
        NSString *c = lx_container(t.bundle);
        if (!c) continue;
        if (!lx_is_patched()) {
            LOG(@"auto-patch: target %@ terdeteksi, apply", t.display);
            lx_apply(cfg);
            return;
        }
    }
}

// ============================================================ UI (referensi HEXSA)
static UIColor *cGold(void)    { return [UIColor colorWithRed:0.831 green:0.686 blue:0.216 alpha:1]; } // D4AF37
static UIColor *cGoldBrd(void) { return [UIColor colorWithRed:0.788 green:0.635 blue:0.153 alpha:1]; } // C9A227
static UIColor *cGoldHi(void)  { return [UIColor colorWithRed:0.910 green:0.773 blue:0.278 alpha:1]; } // E8C547
static UIColor *cGoldLo(void)  { return [UIColor colorWithRed:0.722 green:0.569 blue:0.180 alpha:1]; } // B8912E
static UIColor *cInk(void)     { return [UIColor colorWithRed:0.039 green:0.039 blue:0.039 alpha:1]; } // 0A0A0A
static UIColor *cPanel(void)   { return [UIColor colorWithRed:0.078 green:0.078 blue:0.078 alpha:1]; } // 141414
static UIColor *cGray(void)    { return [UIColor colorWithRed:0.604 green:0.604 blue:0.604 alpha:1]; } // 9A9A9A
static UIColor *cDim(void)     { return [UIColor colorWithRed:0.467 green:0.467 blue:0.467 alpha:1]; } // 777
static UIColor *cGreen(void)   { return [UIColor colorWithRed:0.239 green:0.863 blue:0.518 alpha:1]; } // 3DDC84
static UIColor *cRed(void)     { return [UIColor colorWithRed:0.94 green:0.33 blue:0.33 alpha:1]; }
static UIColor *cLine(void)    { return [UIColor colorWithRed:0.20 green:0.20 blue:0.20 alpha:1]; }   // #333

// hexagon pattern halus untuk latar
static UIView *lx_hex_backdrop(void) {
    UIView *v = [UIView new];
    v.backgroundColor = cInk();
    CAShapeLayer *ln = [CAShapeLayer layer];
    UIBezierPath *p = [UIBezierPath bezierPath];
    CGFloat s = 26, w = 1.5;
    CGFloat hh = s * sqrt(3.0) / 2.0;
    for (CGFloat y = -20; y < 900; y += hh * 2) {
        int row = (int)((y + 20) / (hh * 2));
        for (CGFloat x = -20 + (row % 2 ? s * 1.5 : 0); x < 460; x += s * 3) {
            CGPoint c = CGPointMake(x, y);
            [p moveToPoint:CGPointMake(c.x - s, c.y)];
            [p addLineToPoint:CGPointMake(c.x - s / 2, c.y - hh)];
            [p addLineToPoint:CGPointMake(c.x + s / 2, c.y - hh)];
            [p addLineToPoint:CGPointMake(c.x + s, c.y)];
            [p addLineToPoint:CGPointMake(c.x + s / 2, c.y + hh)];
            [p addLineToPoint:CGPointMake(c.x - s / 2, c.y + hh)];
            [p closePath];
        }
    }
    ln.path = p.CGPath;
    ln.strokeColor = [UIColor colorWithRed:0.831 green:0.686 blue:0.216 alpha:0.06].CGColor;
    ln.fillColor = UIColor.clearColor.CGColor;
    ln.lineWidth = w;
    [v.layer addSublayer:ln];
    return v;
}

@interface LXGoldButton : UIControl
@property (nonatomic, strong) UILabel *title;
@property (nonatomic, strong) CAGradientLayer *grad;
@property (nonatomic, assign) BOOL outline;
@end

@implementation LXGoldButton
- (instancetype)initWithTitle:(NSString *)t outline:(BOOL)outline {
    if ((self = [super init])) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        _outline = outline;
        self.layer.cornerRadius = 10;
        self.layer.borderWidth = 1;
        self.layer.borderColor = cGoldBrd().CGColor;

        if (!outline) {
            _grad = [CAGradientLayer layer];
            _grad.colors = @[(id)cGoldHi().CGColor, (id)cGoldLo().CGColor];
            _grad.startPoint = CGPointMake(0, 0);
            _grad.endPoint = CGPointMake(0, 1);
            _grad.cornerRadius = 10;
            [self.layer insertSublayer:_grad atIndex:0];
            self.backgroundColor = UIColor.clearColor;
        } else {
            self.backgroundColor = cPanel();
        }

        _title = [UILabel new];
        _title.translatesAutoresizingMaskIntoConstraints = NO;
        _title.text = t;
        _title.textAlignment = NSTextAlignmentCenter;
        _title.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
        _title.textColor = outline ? cGold() : [UIColor colorWithRed:0.10 green:0.10 blue:0.10 alpha:1];
        _title.adjustsFontSizeToFitWidth = YES;
        _title.minimumScaleFactor = 0.8;
        [self addSubview:_title];
        [NSLayoutConstraint activateConstraints:@[
            [_title.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
            [_title.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
            [_title.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.leadingAnchor constant:12],
        ]];
    }
    return self;
}
- (void)layoutSubviews { [super layoutSubviews]; _grad.frame = self.bounds; _grad.cornerRadius = 10; }
- (void)setHighlighted:(BOOL)h { [super setHighlighted:h]; self.alpha = h ? 0.7 : 1.0; }
- (void)setEnabled:(BOOL)e { [super setEnabled:e]; self.alpha = e ? 1.0 : 0.45; }
@end

@interface LXVC : UIViewController <UITextFieldDelegate>
@end

@implementation LXVC {
    UIScrollView *_scroll;
    UIView *_content;
    UIImageView *_logo;
    UILabel *_brand, *_brand2;
    UIView *_livePill;
    UILabel *_liveLbl;

    UIView *_keyCard;
    UITextField *_keyField;
    LXGoldButton *_verifyBtn;
    UILabel *_stStatus, *_stStatusV, *_stDur, *_stDurV, *_stHwid, *_stHwidV, *_stSrv, *_stSrvV;

    UIView *_gameCard;
    UILabel *_gameName;
    UILabel *_keyHdr, *_keyLab;
    LXGoldButton *_startBtn, *_resetBtn;

    UILabel *_injLbl, *_injVal;
    UIView *_progTrack, *_progFill;
    UITextView *_console;
    UILabel *_footer;

    LXConfig *_cfg;
    NSMutableArray<NSString *> *_lines;
    BOOL _busy, _licensed;
    UIColor *_lastFillColor;
    CGFloat _lastPct;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = cInk();
    _lines = [NSMutableArray array];

    [self.view addSubview:lx_hex_backdrop()];
    for (UIView *v in self.view.subviews) {
        v.translatesAutoresizingMaskIntoConstraints = NO;
        [NSLayoutConstraint activateConstraints:@[
            [v.topAnchor constraintEqualToAnchor:self.view.topAnchor],
            [v.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
            [v.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
            [v.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor]]];
    }

    _scroll = [UIScrollView new];
    _scroll.translatesAutoresizingMaskIntoConstraints = NO;
    _scroll.alwaysBounceVertical = YES;
    _scroll.showsVerticalScrollIndicator = NO;
    [self.view addSubview:_scroll];
    _content = [UIView new];
    _content.translatesAutoresizingMaskIntoConstraints = NO;
    [_scroll addSubview:_content];

    // ---- logo + brand
    _logo = [[UIImageView alloc] initWithImage:[UIImage imageNamed:@"AppIcon60x60@3x"]];
    _logo.translatesAutoresizingMaskIntoConstraints = NO;
    _logo.contentMode = UIViewContentModeScaleAspectFit;
    _logo.layer.cornerRadius = 22;
    _logo.layer.masksToBounds = YES;
    [_content addSubview:_logo];

    _brand = [UILabel new];
    _brand.translatesAutoresizingMaskIntoConstraints = NO;
    _brand.attributedText = [self spaced:@"HEXSA" size:26 weight:UIFontWeightBlack kern:3.0 color:cGold()];
    _brand.textAlignment = NSTextAlignmentCenter;
    [_content addSubview:_brand];

    _brand2 = [UILabel new];
    _brand2.translatesAutoresizingMaskIntoConstraints = NO;
    _brand2.attributedText = [self spaced:@"INJECTOR" size:17 weight:UIFontWeightHeavy kern:5.0 color:cGold()];
    _brand2.textAlignment = NSTextAlignmentCenter;
    [_content addSubview:_brand2];

    // ---- live build pill
    _livePill = [UIView new];
    _livePill.translatesAutoresizingMaskIntoConstraints = NO;
    _livePill.backgroundColor = [UIColor colorWithRed:0.10 green:0.10 blue:0.10 alpha:1];
    _livePill.layer.cornerRadius = 11;
    _livePill.layer.borderWidth = 1;
    _livePill.layer.borderColor = cGoldBrd().CGColor;
    [_content addSubview:_livePill];

    UIView *dot = [UIView new];
    dot.translatesAutoresizingMaskIntoConstraints = NO;
    dot.backgroundColor = cGreen();
    dot.layer.cornerRadius = 3;
    [_livePill addSubview:dot];

    _liveLbl = [UILabel new];
    _liveLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _liveLbl.text = @"LIVE BUILD v4.0";
    _liveLbl.font = [UIFont systemFontOfSize:10 weight:UIFontWeightSemibold];
    _liveLbl.textColor = [UIColor whiteColor];
    [_livePill addSubview:_liveLbl];

    [NSLayoutConstraint activateConstraints:@[
        [dot.leadingAnchor constraintEqualToAnchor:_livePill.leadingAnchor constant:9],
        [dot.centerYAnchor constraintEqualToAnchor:_livePill.centerYAnchor],
        [dot.widthAnchor constraintEqualToConstant:6],
        [dot.heightAnchor constraintEqualToConstant:6],
        [_liveLbl.leadingAnchor constraintEqualToAnchor:dot.trailingAnchor constant:6],
        [_liveLbl.trailingAnchor constraintEqualToAnchor:_livePill.trailingAnchor constant:-9],
        [_liveLbl.centerYAnchor constraintEqualToAnchor:_livePill.centerYAnchor],
        [_livePill.heightAnchor constraintEqualToConstant:22],
    ]];

    // ---- license card
    _keyCard = [self card];
    [_content addSubview:_keyCard];

    _keyHdr = [UILabel new];
    _keyHdr.translatesAutoresizingMaskIntoConstraints = NO;
    _keyHdr.attributedText = [self spaced:@"LICENSE KEY SYSTEM" size:12 weight:UIFontWeightBold kern:1.2 color:cGold()];
    _keyHdr.textAlignment = NSTextAlignmentCenter;
    [_keyCard addSubview:_keyHdr];

    UILabel *keyLab = [self label:@"ENTER LICENSE KEY" size:9 color:cGray() weight:UIFontWeightSemibold];
    keyLab.attributedText = [self spaced:@"ENTER LICENSE KEY" size:9 weight:UIFontWeightSemibold kern:0.8 color:cGray()];
    _keyLab = keyLab;
    [_keyCard addSubview:keyLab];

    _keyField = [UITextField new];
    _keyField.translatesAutoresizingMaskIntoConstraints = NO;
    _keyField.placeholder = @"****-****-****-****";
    _keyField.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightMedium];
    _keyField.textColor = [UIColor whiteColor];
    _keyField.backgroundColor = cInk();
    _keyField.layer.cornerRadius = 6;
    _keyField.layer.borderWidth = 1;
    _keyField.layer.borderColor = cLine().CGColor;
    _keyField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    _keyField.autocorrectionType = UITextAutocorrectionTypeNo;
    _keyField.spellCheckingType = UITextSpellCheckingTypeNo;
    _keyField.delegate = self;
    _keyField.returnKeyType = UIReturnKeyGo;
    _keyField.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 10, 1)];
    _keyField.leftViewMode = UITextFieldViewModeAlways;
    [_keyCard addSubview:_keyField];

    _verifyBtn = [[LXGoldButton alloc] initWithTitle:@"VERIFY KEY" outline:NO];
    [_verifyBtn addTarget:self action:@selector(doActivate) forControlEvents:UIControlEventTouchUpInside];
    [_keyCard addSubview:_verifyBtn];

    // status rows
    _stStatus = [self label:@"STATUS" size:10 color:cGray() weight:UIFontWeightRegular];
    _stStatusV = [self label:@"—" size:10 color:cDim() weight:UIFontWeightSemibold];
    _stDur    = [self label:@"DURATION REMAINING" size:10 color:cGray() weight:UIFontWeightRegular];
    _stDurV   = [self label:@"—" size:10 color:[UIColor whiteColor] weight:UIFontWeightSemibold];
    _stHwid   = [self label:@"HWID" size:10 color:cGray() weight:UIFontWeightRegular];
    _stHwidV  = [self label:@"—" size:10 color:cDim() weight:UIFontWeightSemibold];
    _stSrv    = [self label:@"SERVER" size:10 color:cGray() weight:UIFontWeightRegular];
    _stSrvV   = [self label:@"—" size:10 color:cDim() weight:UIFontWeightSemibold];
    for (UILabel *l in @[_stStatus,_stStatusV,_stDur,_stDurV,_stHwid,_stHwidV,_stSrv,_stSrvV]) [_keyCard addSubview:l];
    _stStatusV.textAlignment = NSTextAlignmentRight;
    _stDurV.textAlignment = NSTextAlignmentRight;
    _stSrvV.textAlignment = NSTextAlignmentRight;

    // ---- game card
    _gameCard = [self card];
    [_content addSubview:_gameCard];

    UIView *thumb = [UIView new];
    thumb.translatesAutoresizingMaskIntoConstraints = NO;
    thumb.backgroundColor = [UIColor colorWithRed:0.14 green:0.12 blue:0.08 alpha:1];
    thumb.layer.cornerRadius = 17;
    thumb.layer.borderWidth = 1;
    thumb.layer.borderColor = cGoldBrd().CGColor;
    [_gameCard addSubview:thumb];

    UIImageView *thumbIcon = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"scope"]];
    thumbIcon.translatesAutoresizingMaskIntoConstraints = NO;
    thumbIcon.tintColor = cGold();
    thumbIcon.contentMode = UIViewContentModeScaleAspectFit;
    [thumb addSubview:thumbIcon];

    _gameName = [UILabel new];
    _gameName.translatesAutoresizingMaskIntoConstraints = NO;
    _gameName.text = @"DELTA FORCE MOBILE";
    _gameName.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    _gameName.textColor = [UIColor whiteColor];
    [_gameCard addSubview:_gameName];

    UILabel *chev = [UILabel new];
    chev.translatesAutoresizingMaskIntoConstraints = NO;
    chev.text = @"›";
    chev.font = [UIFont systemFontOfSize:22 weight:UIFontWeightBold];
    chev.textColor = cGold();
    [_gameCard addSubview:chev];

    [NSLayoutConstraint activateConstraints:@[
        [thumb.leadingAnchor constraintEqualToAnchor:_gameCard.leadingAnchor constant:12],
        [thumb.centerYAnchor constraintEqualToAnchor:_gameCard.centerYAnchor],
        [thumb.widthAnchor constraintEqualToConstant:34],
        [thumb.heightAnchor constraintEqualToConstant:34],
        [thumbIcon.centerXAnchor constraintEqualToAnchor:thumb.centerXAnchor],
        [thumbIcon.centerYAnchor constraintEqualToAnchor:thumb.centerYAnchor],
        [thumbIcon.widthAnchor constraintEqualToConstant:20],
        [thumbIcon.heightAnchor constraintEqualToConstant:20],
        [_gameName.leadingAnchor constraintEqualToAnchor:thumb.trailingAnchor constant:10],
        [_gameName.centerYAnchor constraintEqualToAnchor:_gameCard.centerYAnchor],
        [chev.trailingAnchor constraintEqualToAnchor:_gameCard.trailingAnchor constant:-12],
        [chev.centerYAnchor constraintEqualToAnchor:_gameCard.centerYAnchor],
        [_gameCard.heightAnchor constraintEqualToConstant:58],
    ]];

    // ---- action buttons
    _startBtn = [[LXGoldButton alloc] initWithTitle:@"⚡  START INJECTOR" outline:NO];
    [_startBtn addTarget:self action:@selector(doApply) forControlEvents:UIControlEventTouchUpInside];
    [_content addSubview:_startBtn];

    _resetBtn = [[LXGoldButton alloc] initWithTitle:@"⟳  RESET" outline:YES];
    [_resetBtn addTarget:self action:@selector(doRestore) forControlEvents:UIControlEventTouchUpInside];
    [_content addSubview:_resetBtn];

    // ---- injection status + progress
    _injLbl = [self label:@"INJECTION STATUS" size:10 color:cGray() weight:UIFontWeightRegular];
    _injVal = [self label:@"IDLE" size:10 color:[UIColor whiteColor] weight:UIFontWeightSemibold];
    _injVal.textAlignment = NSTextAlignmentRight;
    [_content addSubview:_injLbl];
    [_content addSubview:_injVal];

    _progTrack = [UIView new];
    _progTrack.translatesAutoresizingMaskIntoConstraints = NO;
    _progTrack.backgroundColor = [UIColor colorWithRed:0.10 green:0.10 blue:0.10 alpha:1];
    _progTrack.layer.cornerRadius = 4;
    _progTrack.layer.borderWidth = 1;
    _progTrack.layer.borderColor = cGoldBrd().CGColor;
    [_content addSubview:_progTrack];

    _progFill = [UIView new];
    _progFill.translatesAutoresizingMaskIntoConstraints = NO;
    _progFill.backgroundColor = cGold();
    _progFill.layer.cornerRadius = 4;
    [_progTrack addSubview:_progFill];

    // ---- console
    _console = [UITextView new];
    _console.translatesAutoresizingMaskIntoConstraints = NO;
    _console.backgroundColor = cInk();
    _console.textColor = cGreen();
    _console.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightRegular];
    _console.editable = NO;
    _console.layer.cornerRadius = 8;
    _console.layer.borderWidth = 1;
    _console.layer.borderColor = cLine().CGColor;
    _console.textContainerInset = UIEdgeInsetsMake(8, 8, 8, 8);
    [_content addSubview:_console];

    // ---- footer
    _footer = [UILabel new];
    _footer.translatesAutoresizingMaskIntoConstraints = NO;
    _footer.numberOfLines = 1;
    _footer.textAlignment = NSTextAlignmentCenter;
    _footer.font = [UIFont systemFontOfSize:9 weight:UIFontWeightMedium];
    _footer.textColor = cGray();
    _footer.text = @"SUPPORT: @HEXSA_SUPPORT   ·   VERIFIED SECURE BY HEXSA";
    [_content addSubview:_footer];

    [self layoutAll];
    [self reloadCfg];
}

- (NSAttributedString *)spaced:(NSString *)t size:(CGFloat)s weight:(UIFontWeight)w kern:(CGFloat)k color:(UIColor *)c {
    NSMutableAttributedString *a = [[NSMutableAttributedString alloc] initWithString:t];
    [a addAttribute:NSFontAttributeName value:[UIFont systemFontOfSize:s weight:w] range:NSMakeRange(0, a.length)];
    [a addAttribute:NSKernAttributeName value:@(k) range:NSMakeRange(0, a.length)];
    [a addAttribute:NSForegroundColorAttributeName value:c range:NSMakeRange(0, a.length)];
    return a;
}
- (UILabel *)label:(NSString *)t size:(CGFloat)s color:(UIColor *)c weight:(UIFontWeight)w {
    UILabel *l = [UILabel new];
    l.translatesAutoresizingMaskIntoConstraints = NO;
    l.text = t;
    l.font = [UIFont systemFontOfSize:s weight:w];
    l.textColor = c;
    return l;
}
- (UIView *)card {
    UIView *v = [UIView new];
    v.translatesAutoresizingMaskIntoConstraints = NO;
    v.backgroundColor = cPanel();
    v.layer.cornerRadius = 10;
    v.layer.borderWidth = 1;
    v.layer.borderColor = cGoldBrd().CGColor;
    return v;
}

- (void)layoutAll {
    UILayoutGuide *g = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [_scroll.topAnchor constraintEqualToAnchor:g.topAnchor],
        [_scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [_scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [_scroll.bottomAnchor constraintEqualToAnchor:g.bottomAnchor],

        [_content.topAnchor constraintEqualToAnchor:_scroll.topAnchor],
        [_content.leadingAnchor constraintEqualToAnchor:_scroll.leadingAnchor],
        [_content.trailingAnchor constraintEqualToAnchor:_scroll.trailingAnchor],
        [_content.bottomAnchor constraintEqualToAnchor:_scroll.bottomAnchor],
        [_content.widthAnchor constraintEqualToAnchor:_scroll.widthAnchor],

        [_logo.topAnchor constraintEqualToAnchor:_content.topAnchor constant:10],
        [_logo.centerXAnchor constraintEqualToAnchor:_content.centerXAnchor],
        [_logo.widthAnchor constraintEqualToConstant:62],
        [_logo.heightAnchor constraintEqualToConstant:62],

        [_brand.topAnchor constraintEqualToAnchor:_logo.bottomAnchor constant:4],
        [_brand.centerXAnchor constraintEqualToAnchor:_content.centerXAnchor],
        [_brand2.topAnchor constraintEqualToAnchor:_brand.bottomAnchor constant:-2],
        [_brand2.centerXAnchor constraintEqualToAnchor:_content.centerXAnchor],

        [_livePill.topAnchor constraintEqualToAnchor:_brand2.bottomAnchor constant:8],
        [_livePill.centerXAnchor constraintEqualToAnchor:_content.centerXAnchor],

        [_keyCard.topAnchor constraintEqualToAnchor:_livePill.bottomAnchor constant:12],
        [_keyCard.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_keyCard.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],

        [_gameCard.topAnchor constraintEqualToAnchor:_keyCard.bottomAnchor constant:10],
        [_gameCard.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_gameCard.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],

        [_startBtn.topAnchor constraintEqualToAnchor:_gameCard.bottomAnchor constant:12],
        [_startBtn.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_startBtn.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],
        [_startBtn.heightAnchor constraintEqualToConstant:50],

        [_resetBtn.topAnchor constraintEqualToAnchor:_startBtn.bottomAnchor constant:8],
        [_resetBtn.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_resetBtn.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],
        [_resetBtn.heightAnchor constraintEqualToConstant:44],

        [_injLbl.topAnchor constraintEqualToAnchor:_resetBtn.bottomAnchor constant:12],
        [_injLbl.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_injVal.centerYAnchor constraintEqualToAnchor:_injLbl.centerYAnchor],
        [_injVal.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],

        [_progTrack.topAnchor constraintEqualToAnchor:_injLbl.bottomAnchor constant:5],
        [_progTrack.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_progTrack.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],
        [_progTrack.heightAnchor constraintEqualToConstant:8],

        [_progFill.leadingAnchor constraintEqualToAnchor:_progTrack.leadingAnchor],
        [_progFill.topAnchor constraintEqualToAnchor:_progTrack.topAnchor],
        [_progFill.bottomAnchor constraintEqualToAnchor:_progTrack.bottomAnchor],
        [_progFill.widthAnchor constraintEqualToAnchor:_progTrack.widthAnchor multiplier:0.0],

        [_console.topAnchor constraintEqualToAnchor:_progTrack.bottomAnchor constant:10],
        [_console.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_console.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],
        [_console.heightAnchor constraintEqualToConstant:120],

        [_footer.topAnchor constraintEqualToAnchor:_console.bottomAnchor constant:8],
        [_footer.leadingAnchor constraintEqualToAnchor:_content.leadingAnchor constant:14],
        [_footer.trailingAnchor constraintEqualToAnchor:_content.trailingAnchor constant:-14],
        [_footer.bottomAnchor constraintEqualToAnchor:_content.bottomAnchor constant:-14],
    ]];
    [self layoutKeyCard];
}

- (void)layoutKeyCard {
    UIView *c = _keyCard;
    UILabel *keyHdr = _keyHdr;
    UITextField *kf = _keyField;
    LXGoldButton *vb = _verifyBtn;

    [NSLayoutConstraint activateConstraints:@[
        [keyHdr.topAnchor constraintEqualToAnchor:c.topAnchor constant:10],
        [keyHdr.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],
        [keyHdr.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-12],

        [_keyLab.topAnchor constraintEqualToAnchor:_keyHdr.bottomAnchor constant:10],
        [_keyLab.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],

        [kf.topAnchor constraintEqualToAnchor:_keyLab.bottomAnchor constant:4],
        [kf.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],
        [kf.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-12],
        [kf.heightAnchor constraintEqualToConstant:40],

        [vb.topAnchor constraintEqualToAnchor:kf.bottomAnchor constant:8],
        [vb.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],
        [vb.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-12],
        [vb.heightAnchor constraintEqualToConstant:42],

        [_stStatus.topAnchor constraintEqualToAnchor:vb.bottomAnchor constant:10],
        [_stStatus.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],
        [_stStatusV.centerYAnchor constraintEqualToAnchor:_stStatus.centerYAnchor],
        [_stStatusV.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-12],

        [_stDur.topAnchor constraintEqualToAnchor:_stStatus.bottomAnchor constant:5],
        [_stDur.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],
        [_stDurV.centerYAnchor constraintEqualToAnchor:_stDur.centerYAnchor],
        [_stDurV.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-12],

        [_stHwid.topAnchor constraintEqualToAnchor:_stDur.bottomAnchor constant:5],
        [_stHwid.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:12],
        [_stHwidV.centerYAnchor constraintEqualToAnchor:_stHwid.centerYAnchor],
        [_stHwidV.trailingAnchor constraintEqualToAnchor:c.centerXAnchor constant:0],

        [_stSrv.topAnchor constraintEqualToAnchor:_stHwid.topAnchor],
        [_stSrv.leadingAnchor constraintEqualToAnchor:c.centerXAnchor constant:8],
        [_stSrvV.centerYAnchor constraintEqualToAnchor:_stSrv.centerYAnchor],
        [_stSrvV.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-12],

        [_stHwid.bottomAnchor constraintEqualToAnchor:c.bottomAnchor constant:-12],
    ]];
}

// ---- heartbeat ringan saat app kembali aktif
static void lx_heartbeat_async(NSString *key, void (^done)(BOOL ok, NSString *reason)) {
    if (!key.length) { if (done) done(NO, @"no key"); return; }
    NSURL *u = [NSURL URLWithString:[kLicenseURL stringByAppendingString:@"/api/heartbeat"]];
    NSMutableURLRequest *rq = [NSMutableURLRequest requestWithURL:u];
    rq.HTTPMethod = @"POST";
    rq.timeoutInterval = 15;
    [rq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSDictionary *body = @{ @"key": key, @"device_id": lx_device_id() };
    rq.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];

    [[NSURLSession.sharedSession dataTaskWithRequest:rq
        completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            if (e || !d) { if (done) done(YES, @"network"); return; }   // offline != dicabut
            NSHTTPURLResponse *hr = (NSHTTPURLResponse *)r;
            NSString *ts = [hr valueForHTTPHeaderField:@"X-Timestamp"];
            NSString *sig = [hr valueForHTTPHeaderField:@"X-Signature"];
            if (!ts.length || !sig.length || !lx_verify_sig(ts, d, sig)) {
                if (done) done(NO, @"tampered"); return;
            }
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:d options:0 error:NULL];
            if ([j[@"valid"] boolValue]) { if (done) done(YES, @"ok"); return; }
            if (done) done(NO, j[@"reason"] ?: @"invalid");
        }] resume];
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    static BOOL ran = NO;
    if (!ran) {
        ran = YES;
        [self bootSequence];
    }
    [self heartbeatTick];
}

- (void)heartbeatTick {
    NSString *k = lx_kc_get(kKeychainAcct);
    if (!k.length) return;
    lx_heartbeat_async(k, ^(BOOL ok, NSString *reason) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (ok) {
                if ([reason isEqualToString:@"ok"]) {
                    lx_grace_stamp();
                    _stSrvV.text = @"ONLINE";
                    _stSrvV.textColor = cGreen();
                }
                return;
            }
            // dicabut / expired / respons tidak sah
            [self log:[NSString stringWithFormat:@"heartbeat: %@", reason]];
            self->_licensed = NO;
            lx_kc_set(kKeychainAcct, nil);
            lx_grace_clear();
            [self showStatus:@"LICENSE REVOKED" color:cRed()];
            [self setProgress:0.0 text:@"NOT LICENSED"];
            if (lx_journal().count) {
                [self log:@"mengembalikan file asli…"];
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                    NSDictionary *res = lx_restore();
                    for (NSString *l in res[@"log"]) [self log:l];
                });
            }
        });
    });
}

- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }
- (BOOL)textFieldShouldReturn:(UITextField *)tf { [self doActivate]; return YES; }

- (void)reloadCfg {
    _cfg = lx_load_config();
    if (_cfg.targets.count) {
        LXTarget *t = _cfg.targets.firstObject;
        _gameName.text = t.display;
    }
    [self setProgress:0 text:@"IDLE"];
}

- (void)setProgress:(CGFloat)p text:(NSString *)txt {
    _lastPct = p;
    for (NSLayoutConstraint *c in _progTrack.constraints) {
        if (c.firstItem == _progFill && c.firstAttribute == NSLayoutAttributeWidth) {
            c.active = NO;
        }
    }
    [_progTrack addConstraint:[_progFill.widthAnchor constraintEqualToAnchor:_progTrack.widthAnchor
                                                               multiplier:MAX(0.001, p)]];
    _injVal.text = txt ?: [NSString stringWithFormat:@"%.0f%%", p * 100];
    _progFill.backgroundColor = p >= 1.0 ? cGold() : cGoldLo();
}

- (void)log:(NSString *)s {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSDateFormatter *f = [NSDateFormatter new];
        f.dateFormat = @"HH:mm";
        NSString *line = [NSString stringWithFormat:@"[%@] %@",
                          [f stringFromDate:[NSDate date]], s];
        [self->_lines addObject:line];
        if (self->_lines.count > 400) [self->_lines removeObjectAtIndex:0];
        self->_console.text = [self->_lines componentsJoinedByString:@"\n"];
        [self->_console scrollRangeToVisible:NSMakeRange(self->_console.text.length, 0)];
    });
}

- (void)bootSequence {
    [self log:@"initializing LoaderX engine"];
    void *cmlib = lx_cm_lib();
    [self log:cmlib ? @"containermanager: OK" : @"containermanager: FAILED"];
    NSDictionary *j = lx_journal();
    if (j.count) {
        [self log:[NSString stringWithFormat:@"journal: %lu file menunggu reset",
                   (unsigned long)j.count]];
        [self setProgress:0 text:@"PERLU RESET"];
    }
    _stSrvV.text = cmlib ? @"ONLINE" : @"LIMITED";
    _stSrvV.textColor = cmlib ? cGreen() : cRed();
    NSString *saved = lx_kc_get(kKeychainAcct);
    if (saved.length) { _keyField.text = saved; [self verifyKey:saved]; }
    else [self log:@"masukkan license key"];
}

- (void)showStatus:(NSString *)status color:(UIColor *)col {
    _stStatusV.text = status;
    _stStatusV.textColor = col;
}

- (void)doActivate {
    NSString *k = [_keyField.text stringByTrimmingCharactersInSet:
                   NSCharacterSet.whitespaceAndNewlineCharacterSet].uppercaseString;
    if (!k.length) { [self showStatus:@"MASUKKAN KEY" color:cRed()]; return; }
    [self showStatus:@"MEMERIKSA…" color:cGold()];
    [_verifyBtn setEnabled:NO];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *info = nil; NSString *msg = nil;
        LXLicenseState st = lx_validate(k, &info, &msg);
        dispatch_async(dispatch_get_main_queue(), ^{
            [self->_verifyBtn setEnabled:YES];
            if (st == LXLicenseValid) {
                lx_kc_set(kKeychainAcct, k);
                lx_grace_stamp();
                self->_licensed = YES;
                [self showStatus:@"ACTIVE / VERIFIED" color:cGreen()];
                self->_stHwidV.text = @"LOCKED (OK)";
                self->_stHwidV.textColor = cGreen();
                [self log:@"license verified"];
                [self log:@"HWID locked to this device"];
                [self updateDuration:info[@"expires_at"]];
                [self setProgress:1.0 text:@"READY TO INJECT (100%)"];
                UIImpactFeedbackGenerator *h = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleHeavy];
                [h impactOccurred];
            } else {
                self->_licensed = NO;
                [self showStatus:(msg ?: @"INVALID") color:cRed()];
                self->_stHwidV.text = @"UNLOCKED";
                self->_stHwidV.textColor = cRed();
                [self log:[NSString stringWithFormat:@"license ditolak: %@", msg ?: @"?"]];
                [self setProgress:0 text:@"NOT LICENSED"];
            }
        });
    });
}

- (void)verifyKey:(NSString *)k {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *info = nil; NSString *msg = nil;
        LXLicenseState st = lx_validate(k, &info, &msg);

        // offline tapi masih dalam grace → anggap valid
        if (st == LXLicenseNetwork && lx_grace_ok()) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self->_licensed = YES;
                [self showStatus:@"OFFLINE (GRACE)" color:cGold()];
                self->_stHwidV.text = @"LOCKED (OK)";
                self->_stHwidV.textColor = cGreen();
                [self setProgress:1.0 text:@"READY TO INJECT (100%)"];
                [self log:@"offline — masih dalam masa tenggang 48 jam"];
            });
            return;
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            if (st == LXLicenseValid) {
                lx_grace_stamp();
                self->_licensed = YES;
                [self showStatus:@"ACTIVE / VERIFIED" color:cGreen()];
                self->_stHwidV.text = @"LOCKED (OK)";
                self->_stHwidV.textColor = cGreen();
                [self updateDuration:info[@"expires_at"]];
                [self setProgress:1.0 text:@"READY TO INJECT (100%)"];
                [self log:@"lisensi tersimpan valid"];
            } else {
                // bukan offline → lisensi benar-benar tidak berlaku
                NSDictionary *j = lx_journal();
                if (st != LXLicenseNetwork) {
                    lx_kc_set(kKeychainAcct, nil);
                    lx_grace_clear();
                }
                self->_licensed = NO;
                [self showStatus:(msg ?: @"EXPIRED") color:cRed()];
                [self setProgress:0.0 text:@"NOT LICENSED"];

                if (st == LXLicenseExpired || st == LXLicenseInvalid) {
                    [self log:[NSString stringWithFormat:@"lisensi berakhir: %@", msg ?: @"?"]];
                    if (j.count) {
                        [self log:@"mengembalikan file asli otomatis…"];
                        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                            NSDictionary *res = lx_restore();
                            for (NSString *l in res[@"log"]) [self log:l];
                            dispatch_async(dispatch_get_main_queue(), ^{
                                [self log:@"patch dibatalkan karena lisensi tidak berlaku"];
                                [self setProgress:1.0 text:@"RESTORED"];
                            });
                        });
                    }
                } else {
                    [self log:@"lisensi tidak valid lagi"];
                }
            }
        });
    });
}

- (void)updateDuration:(id)exp {
    if (!exp || exp == NSNull.null) { _stDurV.text = @"LIFETIME"; return; }
    NSTimeInterval t = [exp doubleValue] - [[NSDate date] timeIntervalSince1970];
    if (t <= 0) { _stDurV.text = @"EXPIRED"; _stDurV.textColor = cRed(); return; }
    long h = (long)(t / 3600), m = (long)((t - h * 3600) / 60);
    _stDurV.text = h >= 24 ? [NSString stringWithFormat:@"%ldD %ldH", h / 24, h % 24]
                           : [NSString stringWithFormat:@"%ldH %ldM", h, m];
}

- (void)doApply {
    if (_busy) return;
    if (!_licensed) { [self log:@"tolak: lisensi belum aktif"]; [self showStatus:@"NOT LICENSED" color:cRed()]; return; }
    _busy = YES;
    [_startBtn setEnabled:NO]; [_resetBtn setEnabled:NO];
    [self setProgress:0.15 text:@"INJECTING…"];
    [self log:@"── inject dimulai ──"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *res = lx_apply(self->_cfg);
        for (NSString *l in res[@"log"]) [self log:l];
        dispatch_async(dispatch_get_main_queue(), ^{
            BOOL ok = [res[@"ok"] integerValue] > 0;
            [self setProgress:ok ? 1.0 : 0.0 text:ok ? @"INJECTED (100%)" : @"INJECT GAGAL"];
            self->_busy = NO;
            [self->_startBtn setEnabled:YES]; [self->_resetBtn setEnabled:YES];
        });
    });
}

- (void)doRestore {
    if (_busy) return;
    _busy = YES;
    [_startBtn setEnabled:NO]; [_resetBtn setEnabled:NO];
    [self setProgress:0.5 text:@"RESETTING…"];
    [self log:@"── reset dimulai ──"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *res = lx_restore();
        for (NSString *l in res[@"log"]) [self log:l];
        dispatch_async(dispatch_get_main_queue(), ^{
            BOOL ok = [res[@"ok"] integerValue] > 0;
            [self setProgress:ok ? 1.0 : 0.0 text:ok ? @"RESTORED (100%)" : @"RESET GAGAL"];
            self->_busy = NO;
            [self->_startBtn setEnabled:YES]; [self->_resetBtn setEnabled:YES];
        });
    });
}

@end
