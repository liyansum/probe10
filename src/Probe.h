#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// ---- Tool entry points -------------------------------------------------

FOUNDATION_EXPORT NSDictionary *ProbeAppInfo(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeProcessList(NSDictionary *args);

FOUNDATION_EXPORT NSDictionary *ProbeModuleList(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeAddrInfo(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeMemoryRegions(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeMemorySearch(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeMemoryRead(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeMemoryWrite(NSDictionary *args);

FOUNDATION_EXPORT NSDictionary *ProbeObjcClasses(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeObjcClassInfo(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeObjcSearchMethods(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeObjcDump(NSDictionary *args);

FOUNDATION_EXPORT NSDictionary *ProbeUIHierarchy(NSDictionary *args);

// ---- FakeTools-equivalent feature tools -------------------------------

FOUNDATION_EXPORT NSDictionary *ProbeSpoofConfig(NSDictionary *args);     // spoof_config
FOUNDATION_EXPORT NSDictionary *ProbeLocationSpoof(NSDictionary *args);   // location_spoof
FOUNDATION_EXPORT NSDictionary *ProbeWiFiSpoof(NSDictionary *args);       // wifi_spoof
FOUNDATION_EXPORT NSDictionary *ProbeSpeedConfig(NSDictionary *args);     // speed_config
FOUNDATION_EXPORT NSDictionary *ProbeTweaksConfig(NSDictionary *args);    // tweaks_config
FOUNDATION_EXPORT NSDictionary *ProbeMappingConfig(NSDictionary *args);   // mapping_config
FOUNDATION_EXPORT NSDictionary *ProbeAutoClickConfig(NSDictionary *args); // autoclick_config
FOUNDATION_EXPORT NSDictionary *ProbeUITap(NSDictionary *args);           // ui_tap
FOUNDATION_EXPORT NSDictionary *ProbeUIButtons(NSDictionary *args);       // ui_buttons
FOUNDATION_EXPORT NSDictionary *ProbeSecurityInfo(NSDictionary *args);    // security_info
FOUNDATION_EXPORT NSDictionary *ProbeKeychainDump(NSDictionary *args);    // keychain_dump
FOUNDATION_EXPORT NSDictionary *ProbePasteboard(NSDictionary *args);      // pasteboard
FOUNDATION_EXPORT NSDictionary *ProbeClearCache(NSDictionary *args);      // clear_cache

FOUNDATION_EXPORT void ProbeSpoofInit(void);
FOUNDATION_EXPORT void ProbeTweaksInit(void);
FOUNDATION_EXPORT void ProbeMappingInit(void);
FOUNDATION_EXPORT void ProbeAutoClickInit(void);

FOUNDATION_EXPORT NSDictionary *ProbeLogRead(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeLogClear(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeLogControl(NSDictionary *args);

FOUNDATION_EXPORT NSDictionary *ProbeFSList(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeFSRead(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeFSWrite(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeFSDelete(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeFSStat(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbePrefsGet(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbePrefsSet(NSDictionary *args);
FOUNDATION_EXPORT NSDictionary *ProbeConfigScan(NSDictionary *args);

// ---- Shared helpers ----------------------------------------------------

FOUNDATION_EXPORT void ProbeLogInitialize(void);
FOUNDATION_EXPORT void ProbeLogAppend(NSString *stream, NSString *line);

FOUNDATION_EXPORT BOOL ProbeReadMemory(uint64_t addr, void *buf, size_t len);
FOUNDATION_EXPORT NSDictionary * _Nullable ProbeRegionInfoAt(uint64_t addr);
FOUNDATION_EXPORT NSDictionary * _Nullable ProbeModuleForAddress(uint64_t addr);

FOUNDATION_EXPORT id ProbeJSONSafe(id obj);
FOUNDATION_EXPORT NSDictionary *ProbeError(NSString *fmt, ...);
FOUNDATION_EXPORT BOOL ProbeParseU64(id _Nullable v, uint64_t *out);
FOUNDATION_EXPORT NSString *ProbeHexU64(uint64_t v);
FOUNDATION_EXPORT NSString *ProbeArgString(NSDictionary *args, NSString *key, NSString * _Nullable def);
FOUNDATION_EXPORT BOOL ProbeArgBool(NSDictionary *args, NSString *key, BOOL def);
FOUNDATION_EXPORT NSInteger ProbeArgInt(NSDictionary *args, NSString *key, NSInteger def, NSInteger minV, NSInteger maxV);
FOUNDATION_EXPORT double ProbeArgDouble(NSDictionary *args, NSString *key, double def);

NS_ASSUME_NONNULL_END
