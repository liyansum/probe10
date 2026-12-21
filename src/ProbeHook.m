#import "ProbeHook.h"
#import "Probe.h"
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <mach/vm_map.h>
#import <mach/vm_prot.h>
#import <dlfcn.h>
#import <pthread.h>
#import <string.h>
#import <stdio.h>

#ifndef CPU_SUBTYPE_ARM64E
#define CPU_SUBTYPE_ARM64E 2
#endif

BOOL ProbeSwizzleInstanceMethod(Class cls, SEL original, SEL replacement) {
    if (!cls || !original || !replacement) return NO;
    Method origMethod = class_getInstanceMethod(cls, original);
    Method newMethod = class_getInstanceMethod(cls, replacement);
    if (!origMethod || !newMethod) return NO;
    BOOL didAdd = class_addMethod(cls, original,
                                  method_getImplementation(newMethod),
                                  method_getTypeEncoding(newMethod));
    if (didAdd) {
        class_replaceMethod(cls, replacement,
                            method_getImplementation(origMethod),
                            method_getTypeEncoding(origMethod));
    } else {
        method_exchangeImplementations(origMethod, newMethod);
    }
    return YES;
}

BOOL ProbeSwizzleClassMethod(Class cls, SEL original, SEL replacement) {
    if (!cls || !original || !replacement) return NO;
    Class meta = object_getClass(cls);
    if (!meta) return NO;
    Method origMethod = class_getInstanceMethod(meta, original);
    Method newMethod = class_getInstanceMethod(meta, replacement);
    if (!origMethod || !newMethod) return NO;
    BOOL didAdd = class_addMethod(meta, original,
                                  method_getImplementation(newMethod),
                                  method_getTypeEncoding(newMethod));
    if (didAdd) {
        class_replaceMethod(meta, replacement,
                            method_getImplementation(origMethod),
                            method_getTypeEncoding(origMethod));
    } else {
        method_exchangeImplementations(origMethod, newMethod);
    }
    return YES;
}

IMP ProbeReplaceMethodWithBlock(Class cls, SEL selector, BOOL classMethod, id block) {
    if (!cls || !selector || !block) return NULL;
    Class target = classMethod ? object_getClass(cls) : cls;
    Method m = class_getInstanceMethod(target, selector);
    if (!m) return NULL;
    IMP imp = imp_implementationWithBlock(block);
    if (!imp) return NULL;
    return method_setImplementation(m, imp);
}

BOOL ProbePatchOwnMethodWithBlock(Class cls, SEL selector, BOOL classMethod, id (^blockFactory)(IMP)) {
    if (!cls || !selector || !blockFactory) return NO;
    Class target = classMethod ? object_getClass(cls) : cls;
    if (!target) return NO;
    Method m = class_getInstanceMethod(target, selector);
    if (!m) return NO;
    unsigned int n = 0;
    Method *list = class_copyMethodList(target, &n);
    BOOL own = NO;
    for (unsigned int i = 0; i < n; i++) {
        if (method_getName(list[i]) == selector) { own = YES; break; }
    }
    if (list) free(list);
    if (!own) return NO;
    IMP orig = method_getImplementation(m);
    id block = blockFactory(orig);
    if (!block) return NO;
    IMP newImp = imp_implementationWithBlock(block);
    if (!newImp) return NO;
    method_setImplementation(m, newImp);
    return YES;
}

NSInteger ProbePatchMethodInHierarchy(Class rootClass, SEL selector, BOOL classMethod, id (^blockFactory)(IMP)) {
    if (!rootClass || !selector || !blockFactory) return 0;
    int count = objc_getClassList(NULL, 0);
    if (count <= 0) return 0;
    Class *classes = (Class *)malloc(sizeof(Class) * (size_t)count);
    if (!classes) return 0;
    count = objc_getClassList(classes, count);
    NSInteger patched = 0;
    for (int i = 0; i < count; i++) {
        Class cls = classes[i];
        BOOL match = NO;
        for (Class c = cls; c; c = class_getSuperclass(c)) {
            if (c == rootClass) { match = YES; break; }
        }
        if (!match) continue;
        if (ProbePatchOwnMethodWithBlock(cls, selector, classMethod, blockFactory)) patched++;
    }
    free(classes);
    return patched;
}

id ProbeMainThreadSync(id (^block)(void), NSTimeInterval timeout) {
    if (!block) return nil;
    if (pthread_main_np()) {
        @autoreleasepool { return block(); }
    }
    __block id result = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool { result = block(); }
        dispatch_semaphore_signal(sem);
    });
    long waited = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout * NSEC_PER_SEC)));
    if (waited != 0) return nil;
    return result;
}

void ProbeOnMainAsync(dispatch_block_t block) {
    if (!block) return;
    dispatch_async(dispatch_get_main_queue(), block);
}

// ---- minimal fishhook-style rebinding (arm64, non-arm64e images) ------

static BOOL ProbeProtectPage(uint64_t addr, size_t len, vm_prot_t prot);

static BOOL ProbePatchPointer(void **slot, void *replacement, void **outOld) {
    void *cur = *slot;
    if (cur == replacement) return NO;
    uint64_t addr = (uint64_t)(uintptr_t)slot;
    NSDictionary *ri = ProbeRegionInfoAt(addr);
    vm_prot_t oldProt = ri ? (vm_prot_t)[ri[@"prot"] intValue] : (VM_PROT_READ | VM_PROT_WRITE);
    vm_prot_t need = oldProt | VM_PROT_READ | VM_PROT_WRITE;
    if (!ProbeProtectPage(addr, 8, need)) {
        if (!ProbeProtectPage(addr, 8, need | VM_PROT_COPY)) return NO;
    }
    *slot = replacement;
    ProbeProtectPage(addr, 8, oldProt);
    if (outOld) *outOld = cur;
    return YES;
}

static BOOL ProbeProtectPage(uint64_t addr, size_t len, vm_prot_t prot) {
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)0xFFF;
    uintptr_t end = ((uintptr_t)addr + len + 0xFFF) & ~(uintptr_t)0xFFF;
    kern_return_t kr = vm_protect(mach_task_self(),
                                  (vm_address_t)page,
                                  (vm_size_t)(end - page),
                                  FALSE, prot);
    return kr == KERN_SUCCESS;
}

BOOL ProbeRebindSymbol(const char *symbolName, void *replacement, void **outOriginal) {
    if (!symbolName || !replacement) return NO;
    char underscored[512];
    snprintf(underscored, sizeof(underscored), "_%s", symbolName);

    Dl_info selfInfo;
    void *selfBase = NULL;
    if (dladdr((void *)&ProbeRebindSymbol, &selfInfo) != 0) {
        selfBase = selfInfo.dli_fbase;
    }

    uint32_t imageCount = _dyld_image_count();
    void *foundOrig = NULL;
    BOOL any = NO;

    for (uint32_t img = 0; img < imageCount; img++) {
        const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(img);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;
        if ((void *)hdr == selfBase) continue;
        if ((hdr->cpusubtype & 0x00FFFFFFu) == CPU_SUBTYPE_ARM64E) continue;

        const struct symtab_command *symtab = NULL;
        const struct dysymtab_command *dysymtab = NULL;
        const struct load_command *lc = (const struct load_command *)(hdr + 1);
        for (uint32_t c = 0; c < hdr->ncmds; c++) {
            if (lc->cmd == LC_SYMTAB) symtab = (const struct symtab_command *)lc;
            else if (lc->cmd == LC_DYSYMTAB) dysymtab = (const struct dysymtab_command *)lc;
            if (lc->cmdsize == 0) break;
            lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
        }
        if (!symtab || !dysymtab || dysymtab->nindirectsyms == 0) continue;
        if (symtab->nsyms == 0 || symtab->strsize == 0) continue;

        const struct nlist_64 *symbols = (const struct nlist_64 *)((const uint8_t *)hdr + symtab->symoff);
        const char *strtab = (const char *)hdr + symtab->stroff;
        const uint32_t *indirect = (const uint32_t *)((const uint8_t *)hdr + dysymtab->indirectsymoff);
        intptr_t slide = _dyld_get_image_vmaddr_slide(img);

        lc = (const struct load_command *)(hdr + 1);
        for (uint32_t c = 0; c < hdr->ncmds; c++) {
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                const struct section_64 *sects = (const struct section_64 *)(seg + 1);
                for (uint32_t s = 0; s < seg->nsects; s++) {
                    const struct section_64 *sec = &sects[s];
                    uint32_t type = sec->flags & SECTION_TYPE;
                    if (type != S_LAZY_SYMBOL_POINTERS && type != S_NON_LAZY_SYMBOL_POINTERS) continue;
                    uint32_t ptrCount = (uint32_t)(sec->size / sizeof(void *));
                    for (uint32_t i = 0; i < ptrCount; i++) {
                        if ((uint64_t)sec->reserved1 + i >= (uint64_t)dysymtab->nindirectsyms) continue;
                        uint32_t symIdx = indirect[sec->reserved1 + i];
                        if (symIdx == INDIRECT_SYMBOL_LOCAL || symIdx == INDIRECT_SYMBOL_ABS) continue;
                        if (symIdx >= symtab->nsyms) continue;
                        const struct nlist_64 *nl = &symbols[symIdx];
                        if (nl->n_un.n_strx == 0 || nl->n_un.n_strx >= symtab->strsize) continue;
                        const char *name = strtab + nl->n_un.n_strx;
                        if (strcmp(name, underscored) != 0) continue;
                        void **slot = (void **)(slide + sec->addr + i * sizeof(void *));
                        void *old = NULL;
                        if (ProbePatchPointer(slot, replacement, &old)) {
                            any = YES;
                            if (!foundOrig && old) foundOrig = old;
                        }
                    }
                }
            }
            if (lc->cmdsize == 0) break;
            lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
        }
    }
    if (foundOrig && outOriginal) *outOriginal = foundOrig;
    return any;
}

// ---- image added callbacks --------------------------------------------

static NSMutableArray *gImageCallbacks = nil;
static pthread_mutex_t gImageCbLock = PTHREAD_MUTEX_INITIALIZER;

static void ProbeImageAddedProc(const struct mach_header *mh, intptr_t slide) {
    (void)slide;
    NSString *name = @"";
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        if (_dyld_get_image_header(i) == mh) {
            const char *p = _dyld_get_image_name(i);
            if (p) name = [NSString stringWithUTF8String:p] ?: @"";
            break;
        }
    }
    pthread_mutex_lock(&gImageCbLock);
    NSArray *callbacks = gImageCallbacks ? [gImageCallbacks copy] : @[];
    pthread_mutex_unlock(&gImageCbLock);
    for (void (^cb)(NSString *) in callbacks) {
        @try { cb(name); } @catch (__unused NSException *e) {}
    }
}

void ProbeOnImageAdded(void (^callback)(NSString *imageName)) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gImageCallbacks = [NSMutableArray array];
        _dyld_register_func_for_add_image(ProbeImageAddedProc);
    });
    if (!callback) return;
    pthread_mutex_lock(&gImageCbLock);
    [gImageCallbacks addObject:[callback copy]];
    pthread_mutex_unlock(&gImageCbLock);
}
