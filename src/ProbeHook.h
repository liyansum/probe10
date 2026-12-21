#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <mach/mach.h>

NS_ASSUME_NONNULL_BEGIN

// Swizzle two methods that both exist on the class (or its metaclass for class methods).
FOUNDATION_EXPORT BOOL ProbeSwizzleInstanceMethod(Class cls, SEL original, SEL replacement);
FOUNDATION_EXPORT BOOL ProbeSwizzleClassMethod(Class cls, SEL original, SEL replacement);

// Replace a method implementation with a block IMP. Block signature: (self, args...) without _cmd.
// Returns the previous IMP (cast to the proper function pointer to call through), or NULL.
FOUNDATION_EXPORT IMP _Nullable ProbeReplaceMethodWithBlock(Class cls, SEL selector, BOOL classMethod, id block);

// Patch methods that are directly implemented on `cls` (no effect if the method is inherited).
// blockFactory receives the original IMP and returns the replacement block (self, args..., no _cmd).
FOUNDATION_EXPORT BOOL ProbePatchOwnMethodWithBlock(Class cls, SEL selector, BOOL classMethod, id _Nullable (^blockFactory)(IMP original));

// Enumerate every loaded class that is (or inherits from) rootClass and patch its own implementation
// of selector via ProbePatchOwnMethodWithBlock. Returns number of patched implementations.
FOUNDATION_EXPORT NSInteger ProbePatchMethodInHierarchy(Class rootClass, SEL selector, BOOL classMethod, id _Nullable (^blockFactory)(IMP original));

// Patch GOT / lazy symbol pointers for `symbolName` in all loaded arm64 images that import it.
// Only non-arm64e images are touched. Writes the first observed original pointer to *outOriginal.
FOUNDATION_EXPORT BOOL ProbeRebindSymbol(const char *symbolName, void *replacement, void * _Nullable * _Nullable outOriginal);

// Run block on the main thread. Returns nil on timeout (block still runs later).
FOUNDATION_EXPORT id _Nullable ProbeMainThreadSync(id (^block)(void), NSTimeInterval timeout);
FOUNDATION_EXPORT void ProbeOnMainAsync(dispatch_block_t block);

// Observe images loaded after this call (also fires for already loaded images).
FOUNDATION_EXPORT void ProbeOnImageAdded(void (^callback)(NSString *imageName));

NS_ASSUME_NONNULL_END
