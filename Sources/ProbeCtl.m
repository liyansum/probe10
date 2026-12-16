#import <Foundation/Foundation.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <unistd.h>
#import <string.h>
#import <stdlib.h>
#import <pthread.h>
#import "Probes.h"
#import "ProbeLog.h"

// Runtime knobs shared with probe code (declared in their .m as extern).
extern int g_snd_bias_us;     // delay bias for sndreclaim6 timing sweep
extern int g_snd_dst_mode;    // 0 ::1, 1 own global v6

static int ctl_decode(const char *in, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; in[i] && o + 1 < cap; i++) {
        if (in[i] == '%' && in[i+1] && in[i+2]) {
            char h[3] = { in[i+1], in[i+2], 0 };
            out[o++] = (char)strtol(h, NULL, 16);
            i += 2;
        } else if (in[i] == '+') {
            out[o++] = ' ';
        } else {
            out[o++] = in[i];
        }
    }
    out[o] = 0;
    return (int)o;
}

static void ctl_handle(int fd) {
    char req[2048];
    ssize_t n = recv(fd, req, sizeof(req) - 1, 0);
    if (n <= 0) return;
    req[n] = 0;
    static char body[262144];
    snprintf(body, sizeof body, "probe10 ctl\ncommands:\n  ping\n  info\n  bias <us>\n  run sndr6\n  run decmpfs\n  run lz13\n  log [N]\n  grep <substr>\n  dst <0|1>\n");

    char *q = strstr(req, "/c?c=");
    if (q) {
        char cmd[1024];
        ctl_decode(q + 5, cmd, sizeof cmd);
        char *e = strpbrk(cmd, " \r\n");
        if (e) *e = 0;
        if (!strcmp(cmd, "ping")) {
            snprintf(body, sizeof body, "pong\n");
        } else if (!strcmp(cmd, "info")) {
            snprintf(body, sizeof body, "bias=%d dst=%d\n", g_snd_bias_us, g_snd_dst_mode);
        } else if (!strcmp(cmd, "log")) {
            int want = e ? atoi(e + 1) : 30;
            if (want < 10) want = 10;
            if (want > 4000) want = 4000;
            NSString *t = [[ProbeLog shared] tail:(NSUInteger)want];
            snprintf(body, sizeof body, "%s", t ? t.UTF8String : "(null)");
        } else if (!strcmp(cmd, "grep")) {
            char *pat = e ? e + 1 : "";
            while (*pat == ' ') pat++;
            { char *sp = strpbrk(pat, " \r\n"); if (sp) *sp = 0; }
            NSString *all = [NSString stringWithContentsOfFile:[[ProbeLog shared] logPath]
                                                      encoding:NSUTF8StringEncoding error:nil];
            size_t o = 0;
            if (all) {
                NSArray<NSString *> *lines = [all componentsSeparatedByString:@"\n"];
                NSInteger start = (NSInteger)lines.count - 4000; if (start < 0) start = 0;
                for (NSInteger i = start; i < (NSInteger)lines.count; i++) {
                    NSString *ln = lines[(NSUInteger)i];
                    if (pat[0] == 0 || [ln rangeOfString:[NSString stringWithUTF8String:pat]].location != NSNotFound) {
                        size_t l = strlen(ln.UTF8String);
                        if (o + l + 2 >= sizeof body - 1) break;
                        memcpy(body + o, ln.UTF8String, l); o += l; body[o++] = '\n';
                    }
                }
                if (o == 0) { snprintf(body, sizeof body, "(no match)\n"); }
                else body[o] = 0;
            } else snprintf(body, sizeof body, "(no log)\n");
        } else if (!strcmp(cmd, "dst")) {
            int v = e ? atoi(e + 1) : 0;
            g_snd_dst_mode = v;
            snprintf(body, sizeof body, "dst=%d\n", g_snd_dst_mode);
        } else if (!strcmp(cmd, "bias")) {
            int v = e ? atoi(e + 1) : 0;
            g_snd_bias_us = v;
            snprintf(body, sizeof body, "bias=%d\n", g_snd_bias_us);
        } else if (!strcmp(cmd, "run")) {
            char *p = e ? e + 1 : "";
            while (*p == ' ') p++;
            { char *sp = strpbrk(p, " \r\n"); if (sp) *sp = 0; }
            [[ProbeLog shared] log:@"ctl: run %s (bias=%d)", p, g_snd_bias_us];
            if (!strcmp(p, "sndr6")) { ProbeSndReclaim6(); snprintf(body, sizeof body, "sndr6 done\n"); }
            else if (!strcmp(p, "decmpfs")) { ProbeDecmpfs(); snprintf(body, sizeof body, "decmpfs done\n"); }
            else if (!strcmp(p, "lz13")) { ProbeLZ13(); snprintf(body, sizeof body, "lz13 done\n"); }
            else snprintf(body, sizeof body, "unknown probe: %s\n", p);
        } else {
            snprintf(body, sizeof body, "unknown cmd: %s\n", cmd);
        }
    }
    char hdr[256];
    int hl = snprintf(hdr, sizeof hdr, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", strlen(body));
    (void)write(fd, hdr, hl);
    (void)write(fd, body, strlen(body));
}

static void *ctl_loop(void *arg) {
    (void)arg;
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) { [[ProbeLog shared] log:@"ctl: socket fail"]; return NULL; }
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(8899);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) != 0) {
        [[ProbeLog shared] log:@"ctl: bind 127.0.0.1:8899 failed errno=%d", errno];
        close(ls);
        return NULL;
    }
    if (listen(ls, 4) != 0) { close(ls); return NULL; }
    [[ProbeLog shared] log:@"ctl: listening on 127.0.0.1:8899"];
    for (;;) {
        int c = accept(ls, NULL, NULL);
        if (c < 0) continue;
        ctl_handle(c);
        close(c);
    }
    return NULL;
}

void ProbeCtlStart(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, ctl_loop, NULL) == 0) {
        pthread_detach(th);
    }
}
