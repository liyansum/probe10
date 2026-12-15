#import <Foundation/Foundation.h>
#import "Probes.h"
#import "ProbeLog.h"
#import "lzbitmap_probe.h"

void ProbeLZ13(void) {
    int rc = run_lzbitmap_probe(64);
    [[ProbeLog shared] log:@"lz13: run_lzbitmap_probe(64) rc=%d", rc];
}
