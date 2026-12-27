#import "krw.h"

#import <UIKit/UIKit.h>
#import <sys/sysctl.h>
#import <stdlib.h>
#import <mach/mach.h>
#import "../sources/krw/offsets_24b119_h15g.h"

static NSString *SystemValue(const char *name)
{
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size < 2) {
        return @"?";
    }

    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0) {
        return @"?";
    }
    return [NSString stringWithUTF8String:data.bytes] ?: @"?";
}


static void ProbeLogLine(NSString *line)
{
    static NSFileHandle *handle;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *path = [NSHomeDirectory()
            stringByAppendingPathComponent:@"Documents/RebootProbe.log"];
        [NSFileManager.defaultManager createFileAtPath:path
                                              contents:nil
                                            attributes:nil];
        handle = [NSFileHandle fileHandleForWritingAtPath:path];
        [handle seekToEndOfFile];
    });
    if (!handle || !line.length) return;
    NSData *data = [[line stringByAppendingString:@"\n"]
        dataUsingEncoding:NSUTF8StringEncoding];
    @try { [handle writeData:data]; } @catch (__unused NSException *e) {}
}

static BOOL RC24KptrOK(uint64_t v)
{
    if (!v || (v >> 48) != 0xffff) return NO;
    uint64_t top = v >> 32;
    return top >= 0xffffffc0ULL && top <= 0xfffffff0ULL;
}

static uint64_t RC24Canon(uint64_t raw)
{
    if (!raw) return 0;
    return (raw & RC24B119_KPTR_MASK) | RC24B119_KPTR_HIGH;
}

static BOOL RC24ReadBytes(uint64_t address, void *out, size_t len)
{
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (krw_kreadbuf(address, out, len) == KRWStatusOK) return YES;
        usleep(20000);
    }
    return NO;
}

static BOOL RC24Read64(uint64_t address, uint64_t *out)
{
    uint64_t value = 0;
    if (!RC24ReadBytes(address, &value, sizeof(value))) return NO;
    if (out) *out = value;
    return YES;
}

static BOOL RC24Read32(uint64_t address, uint32_t *out)
{
    uint32_t value = 0;
    if (!RC24ReadBytes(address, &value, sizeof(value))) return NO;
    if (out) *out = value;
    return YES;
}

static BOOL RC24ReadPtr(uint64_t address, uint64_t *out)
{
    uint64_t raw = 0;
    if (!RC24Read64(address, &raw)) return NO;
    uint64_t ptr = RC24Canon(raw);
    if (!RC24KptrOK(ptr)) return NO;
    if (out) *out = ptr;
    return YES;
}

static BOOL RC24ReadSMRPtr(uint64_t address, uint64_t *out)
{
    uint64_t ptr = 0;
    if (!RC24ReadPtr(address, &ptr)) return NO;
    const uint64_t bits = 2ULL << 37;
    const uint64_t case1 = 0xFFFFFFFFFFFFC000ULL & ~bits;
    const uint64_t case2 = 0xFFFFFFFFFFFFFFE0ULL & ~bits;
    if ((ptr & bits) == 0) {
        if (ptr) ptr = (ptr & case1) | bits;
    } else {
        ptr = (ptr & case2) | bits;
    }
    if (!RC24KptrOK(ptr)) return NO;
    if (out) *out = ptr;
    return YES;
}

static uint32_t RC24PIDHash(uint32_t pid)
{
    pid ^= pid >> 16;
    pid *= UINT32_C(0x7feb352d);
    pid ^= pid >> 15;
    pid *= UINT32_C(0x846ca68b);
    pid ^= pid >> 16;
    return pid;
}

static BOOL RC24ProcComm(uint64_t proc, char *out, size_t outSize)
{
    if (!proc || outSize == 0) return NO;
    uint8_t buffer[32] = {0};
    if (!RC24ReadBytes(proc + 0x560ULL, buffer, 16)) return NO;
    if (!RC24ReadBytes(proc + 0x570ULL, buffer + 16, 16)) {
        // second window may be optional for short names, keep zeros
    }
    // p_comm begins at proc+0x56d, offset 13 into the first 16-byte window.
    size_t n = 19;
    if (n >= outSize) n = outSize - 1;
    memcpy(out, buffer + 13, n);
    out[n] = '\0';
    return YES;
}

static BOOL RC24ProcCommMatches(uint64_t proc, const char *name)
{
    size_t n = strlen(name);
    if (!n) return NO;
    uint8_t first[16] = {0};
    if (!RC24ReadBytes(proc + 0x560ULL, first, sizeof(first))) return NO;
    const size_t off = 13;
    size_t firstAvail = 16 - off; // 3
    size_t check = n < firstAvail ? n : firstAvail;
    if (memcmp(first + off, name, check) != 0) return NO;
    if (n <= firstAvail) {
        if (n < firstAvail) return first[off + n] == '\0';
        return YES;
    }
    uint8_t second[16] = {0};
    if (!RC24ReadBytes(proc + 0x570ULL, second, sizeof(second))) return NO;
    size_t rest = n - firstAvail;
    if (rest > sizeof(second)) return NO;
    if (memcmp(second, name + firstAvail, rest) != 0) return NO;
    if (rest < sizeof(second)) return second[rest] == '\0';
    return YES;
}

static uint64_t RC24TaskForProc(uint64_t proc, uint64_t *procROOut,
                                 uint64_t *taskDirectOut,
                                 uint64_t *taskViaROOut)
{
    uint64_t procRO = 0, taskViaRO = 0, taskDirect = 0;
    BOOL roOK = RC24ReadPtr(proc + RC24B119_PROC_PROC_RO, &procRO);
    if (roOK) RC24ReadPtr(procRO + RC24B119_PROC_RO_TASK, &taskViaRO);
    RC24ReadPtr(proc + RC24B119_PROC_TASK, &taskDirect);
    if (procROOut) *procROOut = procRO;
    if (taskDirectOut) *taskDirectOut = taskDirect;
    if (taskViaROOut) *taskViaROOut = taskViaRO;
    // 24B119 (A16/H15G) resolves task through proc_ro -> pr_task; the direct
    // proc+0x768 slot reads zero on this build. Prefer proc_ro path.
    if (RC24KptrOK(taskViaRO)) return taskViaRO;
    if (RC24KptrOK(taskDirect)) return taskDirect;
    return 0;
}

static uint64_t RC24ProcByPIDHash(uint32_t pid, uint64_t slide,
                                  void (^logLine)(NSString *))
{
    uint64_t descriptor = 0;
    if (!RC24Read64(RC24B119_PID_HASH_DESCRIPTOR_STATIC + slide, &descriptor)) {
        logLine(@"RC24 self: pid hash descriptor read failed");
        return 0;
    }
    unsigned shift = (unsigned)((descriptor >> 48) & 0xff);
    uint64_t mask = UINT64_MAX >> shift;
    uint64_t table = (descriptor & UINT64_C(0x0000FFFFFFFFFFFF)) |
                     UINT64_C(0xFFFF000000000000);
    logLine([NSString stringWithFormat:
        @"RC24 self: pid hash desc=%#llx shift=%u table=%#llx mask=%#llx",
        descriptor, shift, table, mask]);
    if (!descriptor || shift < 32 || shift > 63 || mask < 7 ||
        mask > UINT32_MAX || (mask & (mask + 1)) != 0 ||
        !RC24KptrOK(table) || (table & 7) != 0) {
        return 0;
    }
    uint64_t index = (uint64_t)RC24PIDHash(pid) & mask;
    uint64_t link = 0;
    if (!RC24ReadPtr(table + index * 8, &link)) return 0;
    logLine([NSString stringWithFormat:
        @"RC24 self: pid=%u index=%llu bucket=%#llx link=%#llx",
        pid, index, table + index * 8, link]);
    for (int depth = 0; depth < 16 && link; ++depth) {
        if ((link & 7) != 0 || link < 0xa0 || !RC24KptrOK(link)) break;
        uint32_t got = 0;
        if (!RC24Read32(link - 0x40, &got)) break;
        if (got == pid) return link - 0xa0;
        uint64_t next = 0;
        if (!RC24ReadPtr(link, &next)) break;
        link = next;
    }
    return 0;
}

static uint64_t RC24ProcByAllprocWalk(uint32_t wantPID, uint64_t allproc,
                                      int maxCount, int *outScanned,
                                      void (^logLine)(NSString *))
{
    uint64_t cur = 0;
    if (!RC24ReadPtr(allproc, &cur)) return 0;
    int scanned = 0;
    for (int i = 0; i < maxCount && RC24KptrOK(cur); ++i) {
        scanned++;
        uint32_t pid = 0;
        if (RC24Read32(cur + RC24B119_PROC_PID, &pid) && pid == wantPID) {
            if (outScanned) *outScanned = scanned;
            return cur;
        }
        uint64_t rawNext = 0;
        if (!RC24Read64(cur, &rawNext)) break;
        uint64_t next = RC24Canon(rawNext);
        if (!next || next == cur || next == allproc || !RC24KptrOK(next)) break;
        cur = next;
    }
    if (outScanned) *outScanned = scanned;
    return 0;
}

@interface TerminusViewController : UIViewController
@property(nonatomic) UITextView *output;
@property(nonatomic) UIButton *runButton;
@property(nonatomic) NSMutableArray<NSString *> *pendingLogs;
@property(nonatomic) BOOL logFlushPending;
@property(nonatomic) BOOL running;
@property(nonatomic) BOOL autoStarted;
@end

@implementation TerminusViewController

- (NSString *)headerText
{
    return [NSString stringWithFormat:
        @"Reboot Probe - SAFE READ-ONLY TEST\n%@ / %@\n\nKRW init + read-only kernel reads of self, SpringBoard and launchd.\nNo writes, no thread injection, no RemoteCall, no reboot.\nTap RUN READ TEST.\n",
        SystemValue("hw.machine"), SystemValue("kern.osversion")];
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;

    self.output = [UITextView new];
    self.output.translatesAutoresizingMaskIntoConstraints = NO;
    self.output.backgroundColor = UIColor.blackColor;
    self.output.textColor = UIColor.whiteColor;
    self.output.font = [UIFont monospacedSystemFontOfSize:12
                                                   weight:UIFontWeightRegular];
    self.output.editable = NO;
    self.output.alwaysBounceVertical = YES;
    self.output.text = self.headerText;
    self.pendingLogs = [NSMutableArray array];

    self.runButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.runButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.runButton.backgroundColor = UIColor.whiteColor;
    self.runButton.tintColor = UIColor.blackColor;
    self.runButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                               weight:UIFontWeightSemibold];
    [self.runButton setTitle:@"RUN READ TEST" forState:UIControlStateNormal];
    [self.runButton addTarget:self action:@selector(run)
             forControlEvents:UIControlEventTouchUpInside];

    [self.view addSubview:self.output];
    [self.view addSubview:self.runButton];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.output.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.output.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor
                                                  constant:12],
        [self.output.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor
                                                   constant:-12],
        [self.output.bottomAnchor constraintEqualToAnchor:self.runButton.topAnchor],
        [self.runButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.runButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.runButton.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor
                                                    constant:-10],
        [self.runButton.heightAnchor constraintEqualToConstant:44],
    ]];
}

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    if (self.autoStarted ||
        ![NSProcessInfo.processInfo.arguments containsObject:@"--auto"]) {
        return;
    }
    self.autoStarted = YES;
    [self run];
}

- (void)appendNow:(NSString *)line
{
    if (!line.length) return;
    ProbeLogLine(line);
    self.output.text = [self.output.text stringByAppendingFormat:@"%@\n", line];
    [self.output scrollRangeToVisible:NSMakeRange(self.output.text.length, 0)];
}

- (void)flushLogs
{
    if (!self.pendingLogs.count) return;
    [self appendNow:[self.pendingLogs componentsJoinedByString:@"\n"]];
    [self.pendingLogs removeAllObjects];
}

- (void)append:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self flushLogs];
        [self appendNow:line];
    });
}

- (void)appendLog:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.pendingLogs addObject:line];
        if (self.logFlushPending) return;
        self.logFlushPending = YES;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 250 * NSEC_PER_MSEC),
                       dispatch_get_main_queue(), ^{
            self.logFlushPending = NO;
            [self flushLogs];
        });
    });
}

- (void)appendStage:(NSString *)title
{
    [self append:[NSString stringWithFormat:@"\n== %@ ==", title]];
}

- (void)setRunTitle:(NSString *)title
{
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.runButton setTitle:title forState:UIControlStateNormal];
    });
}

- (void)finish:(int)status
{
    dispatch_async(dispatch_get_main_queue(), ^{
        self.running = NO;
        self.runButton.enabled = status != KRWStatusOK;
        [self.runButton setTitle:status == KRWStatusOK ? @"PASS" : @"TRY AGAIN"
                         forState:UIControlStateNormal];
    });
}

- (void)run
{
    if (self.running) return;
    self.running = YES;
    self.runButton.enabled = NO;
    self.output.text = self.headerText;
    [self.runButton setTitle:@"PREFLIGHT" forState:UIControlStateNormal];
    ProbeLogLine(@"\n=== Reboot Probe safe read test started ===");
    [self appendStage:@"Safe read-only probe"];
    [self append:@"No kernel writes, no thread injection, no RemoteCall. KRW init + kernel pointer chain reads only."];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        krw_log_block_t logger = ^(NSString *line) {
            [self appendLog:line];
        };
        int status = krw_init(logger);
        if (status == KRWStatusSlideStaged) {
            [self append:@"KASLR slide staged; calling krw_init again."];
            status = krw_init(logger);
        }
        if (status != KRWStatusOK) {
            [self appendStage:@"FAIL"];
            [self append:krw_last_error() ?: @"krw_init failed."];
            [self finish:status];
            return;
        }
        KRWInfo info = krw_info();
        uint64_t slide = info.kernelSlide;
        [self setRunTitle:@"READING"];
        [self append:[NSString stringWithFormat:
            @"krw_init OK base=%#llx slide=%#llx capabilities=%#llx",
            info.kernelBase, slide, info.capabilities]];

        int beginStatus = krw_kread_bulk_session_begin();
        if (beginStatus != KRWStatusOK) {
            NSString *err = [krw_last_error() copy];
            int deinitStatus = krw_deinit();
            [self appendStage:@"FAIL"];
            [self append:[NSString stringWithFormat:
                @"bulk_session_begin failed status=%d: %@ deinit=%d",
                beginStatus, err ?: @"unknown", deinitStatus]];
            [self finish:beginStatus];
            return;
        }

        BOOL ok = YES;
        NSString *failReason = @"";
        uint64_t kheader = 0;
        BOOL kheaderOK = RC24Read64(info.kernelBase, &kheader);
        [self append:[NSString stringWithFormat:
            @"kernelBase %#llx firstQword=%#llx ok=%d (expect %#llx)",
            info.kernelBase, kheader, kheaderOK, 0x100000cfeedfacfULL]];
        if (!kheaderOK || kheader != 0x100000cfeedfacfULL) {
            ok = NO; failReason = @"kernel Mach-O header read failed";
        }
        uint64_t allproc = RC24B119_ALLPROC_STATIC + slide;
        uint64_t firstProc = 0;
        BOOL allprocOK = RC24ReadPtr(allproc, &firstProc);
        [self append:[NSString stringWithFormat:
            @"RC24 allproc static=%#llx runtime=%#llx first=%#llx ok=%d",
            RC24B119_ALLPROC_STATIC, allproc, firstProc, allprocOK]];
        if (!allprocOK) { ok = NO; failReason = @"allproc read invalid"; }

        uint32_t selfPID = (uint32_t)getpid();
        uint64_t selfProc = 0;
        if (ok) {
            selfProc = RC24ProcByPIDHash(selfPID, slide, ^(NSString *line) {
                [self append:line];
            });
            if (!selfProc) {
                [self append:@"RC24 self: hash lookup missed; walking allproc"];
                int scanned = 0;
                selfProc = RC24ProcByAllprocWalk(selfPID, allproc, 512, &scanned,
                    ^(NSString *line) { [self append:line]; });
                [self append:[NSString stringWithFormat:
                    @"RC24 self: allproc fallback scanned=%d proc=%#llx", scanned, selfProc]];
            }
        }
        if (!selfProc || !RC24KptrOK(selfProc)) {
            ok = NO; failReason = @"self proc not found";
            [self append:@"RC24 self: FAIL proc not found"];
        } else {
            uint32_t pidCheck = 0;
            RC24Read32(selfProc + RC24B119_PROC_PID, &pidCheck);
            char comm[24] = {0};
            RC24ProcComm(selfProc, comm, sizeof(comm));
            [self append:[NSString stringWithFormat:
                @"RC24 self: proc=%#llx pid=%u pidCheck=%u comm='%s'",
                selfProc, selfPID, pidCheck, comm]];
            if (pidCheck != selfPID) { ok = NO; failReason = @"self pid mismatch"; }
        }

        uint64_t selfTask = 0, procRO = 0, taskViaRO = 0, taskDirect = 0;
        if (ok) {
            selfTask = RC24TaskForProc(selfProc, &procRO, &taskDirect, &taskViaRO);
            [self append:[NSString stringWithFormat:
                @"RC24 self: procRO=%#llx taskViaRO=%#llx taskDirect=%#llx chosen=%#llx (prefer proc_ro->pr_task)",
                procRO, taskViaRO, taskDirect, selfTask]];
            if (!RC24KptrOK(selfTask)) { ok = NO; failReason = @"self task pointer invalid"; }
        }

        uint64_t selfSpace = 0, selfMap = 0, selfThreadsHead = 0, selfBSD = 0;
        if (ok) {
            BOOL spaceOK = RC24ReadPtr(selfTask + RC24B119_TASK_ITK_SPACE, &selfSpace);
            BOOL mapOK = RC24ReadPtr(selfTask + RC24B119_TASK_MAP, &selfMap);
            BOOL threadsOK = RC24ReadPtr(selfTask + RC24B119_TASK_THREADS, &selfThreadsHead);
            BOOL bsdOK = RC24ReadPtr(selfTask + RC24B119_TASK_BSD_INFO_RO, &selfBSD);
            uint64_t guard = 0;
            RC24Read64(selfTask + RC24B119_TASK_EXC_GUARD, &guard);
            [self append:[NSString stringWithFormat:
                @"RC24 self: task=%#llx space=%#llx(map=%d) map=%#llx(ok=%d) threadsHead=%#llx(ok=%d) bsdInfoRO=%#llx(ok=%d) excGuard@614=%#llx",
                selfTask, selfSpace, spaceOK, selfMap, mapOK,
                selfThreadsHead, threadsOK, selfBSD, bsdOK, guard]];
            if (!spaceOK || !mapOK || !threadsOK) {
                ok = NO; failReason = @"self task fields invalid";
            }
        }

        int threadCount = 0;
        if (ok) {
            uint64_t headAddr = selfTask + RC24B119_TASK_THREADS;
            uint64_t cur = selfThreadsHead;
            for (int i = 0; i < 32 && RC24KptrOK(cur) && cur != headAddr; ++i) {
                uint64_t tro = 0, next = 0;
                BOOL troOK = RC24ReadPtr(cur + RC24B119_THREAD_T_TRO, &tro);
                uint64_t troOwner = 0, troTask = 0;
                if (troOK) {
                    RC24ReadPtr(tro + RC24B119_THREAD_RO_OWNER, &troOwner);
                    RC24ReadPtr(tro + RC24B119_THREAD_RO_TASK, &troTask);
                }
                uint32_t options = 0, ctid = 0, flags = 0;
                uint64_t cpuData = 0;
                RC24Read32(cur + RC24B119_THREAD_OPTIONS, &options);
                RC24Read32(cur + RC24B119_THREAD_CTID, &ctid);
                RC24ReadPtr(cur + RC24B119_THREAD_CPU_DATA, &cpuData);
                RC24Read32(cur + RC24B119_THREAD_MACHINE_FLAGS, &flags);
                BOOL nextOK = RC24ReadPtr(cur + RC24B119_THREAD_TASK_THREADS, &next);
                if (i < 4) {
                    [self append:[NSString stringWithFormat:
                        @"RC24 thread[%d]: %#llx tro=%#llx(ok=%d owner=%#llx task=%#llx troTaskMatch=%d) next=%#llx(ok=%d) options=%#x ctid=%u cpuData=%#llx flags=%#x",
                        i, cur, tro, troOK, troOwner, troTask,
                        troTask == selfTask, next, nextOK, options, ctid, cpuData, flags]];
                }
                if (troOK && troTask == selfTask) threadCount++;
                if (!nextOK) break;
                if (next == cur || next == headAddr) break;
                cur = next;
            }
            [self append:[NSString stringWithFormat:
                @"RC24 self: thread chain scanned, matchingTaskThreads=%d", threadCount]];
            if (threadCount == 0) { ok = NO; failReason = @"no self thread with matching thread_ro.task"; }
        }

        if (ok) {
            mach_port_t taskPort = mach_task_self();
            uint64_t table = 0, entry = 0, object = 0, kobject = 0;
            BOOL tableOK = RC24ReadSMRPtr(selfSpace + RC24B119_IPC_SPACE_TABLE, &table);
            if (tableOK) {
                entry = table + ((uint64_t)(uint32_t)taskPort >> 8) *
                        RC24B119_IPC_ENTRY_SIZE;
                RC24ReadPtr(entry + RC24B119_IPC_ENTRY_OBJECT, &object);
                if (object) RC24ReadPtr(object + RC24B119_IPC_PORT_KOBJECT, &kobject);
            }
            [self append:[NSString stringWithFormat:
                @"RC24 self: ipc taskPort=0x%x space=%#llx table=%#llx(ok=%d) entry=%#llx object=%#llx kobject=%#llx taskMatch=%d",
                taskPort, selfSpace, table, tableOK, entry, object, kobject,
                kobject == selfTask]];
            if (!tableOK || !object || kobject != selfTask) {
                ok = NO; failReason = @"IPC task-port -> sense space -> entry -> port -> kobject chain failed";
            }
        }

        // Read-only SpringBoard search via allproc comm scan (p_comm prefix first).
        if (ok) {
            [self append:@"RC24 SpringBoard: scanning allproc (read-only, comm match)..."];
            uint64_t cur = firstProc;
            uint64_t sbProc = 0;
            int scanned = 0;
            for (int i = 0; i < 600 && RC24KptrOK(cur); ++i) {
                scanned++;
                if (RC24ProcCommMatches(cur, "SpringBoard")) { sbProc = cur; break; }
                uint64_t rawNext = 0;
                if (!RC24Read64(cur, &rawNext)) break;
                uint64_t next = RC24Canon(rawNext);
                if (!next || next == cur || next == allproc || !RC24KptrOK(next)) break;
                cur = next;
                if ((i % 25) == 24) {
                    [self append:[NSString stringWithFormat:
                        @"RC24 SpringBoard: scanned=%d cur=%#llx", scanned, cur]];
                }
            }
            if (sbProc) {
                uint32_t sbPID = 0;
                char sbComm[24] = {0};
                RC24Read32(sbProc + RC24B119_PROC_PID, &sbPID);
                RC24ProcComm(sbProc, sbComm, sizeof(sbComm));
                uint64_t sbTask = 0, sbSpace = 0, sbThreads = 0;
                uint64_t sbProcRO = 0, sbTaskViaRO = 0, sbTaskDirect = 0;
                sbTask = RC24TaskForProc(sbProc, &sbProcRO, &sbTaskDirect, &sbTaskViaRO);
                BOOL sbTaskOK = RC24KptrOK(sbTask);
                if (sbTaskOK) {
                    RC24ReadPtr(sbTask + RC24B119_TASK_ITK_SPACE, &sbSpace);
                    RC24ReadPtr(sbTask + RC24B119_TASK_THREADS, &sbThreads);
                }
                [self append:[NSString stringWithFormat:
                    @"RC24 SpringBoard: FOUND proc=%#llx pid=%u comm='%s' procRO=%#llx taskViaRO=%#llx taskDirect=%#llx task=%#llx(ok=%d) space=%#llx threadsHead=%#llx scanned=%d",
                    sbProc, sbPID, sbComm, sbProcRO, sbTaskViaRO, sbTaskDirect,
                    sbTask, sbTaskOK, sbSpace, sbThreads, scanned]];
                if (!sbTaskOK || !RC24KptrOK(sbSpace) || !RC24KptrOK(sbThreads)) {
                    ok = NO; failReason = @"SpringBoard proc_ro/task/space/threads chain invalid";
                }
            } else {
                [self append:[NSString stringWithFormat:
                    @"RC24 SpringBoard: NOT FOUND after scanning=%d", scanned]];
                ok = NO; failReason = @"SpringBoard process not found";
            }
        }

        // Read-only launchd walk: locates PID 1 proc/task/space/thread chain.
        if (ok) {
            [self append:@"RC24 launchd: scanning allproc for pid 1 (read-only)..."];
            uint64_t ldCur = firstProc;
            uint64_t ldProc = 0;
            int ldScanned = 0;
            for (int i = 0; i < 600 && RC24KptrOK(ldCur); ++i) {
                ldScanned++;
                uint32_t lpid = 0;
                if (RC24Read32(ldCur + RC24B119_PROC_PID, &lpid) && lpid == 1) {
                    ldProc = ldCur;
                    break;
                }
                uint64_t rawNext = 0;
                if (!RC24Read64(ldCur, &rawNext)) break;
                uint64_t next = RC24Canon(rawNext);
                if (!next || next == ldCur || next == allproc || !RC24KptrOK(next)) break;
                ldCur = next;
            }
            if (ldProc) {
                char comm[24] = {0};
                RC24ProcComm(ldProc, comm, sizeof(comm));
                uint64_t ldRO = 0, ldTaskViaRO = 0, ldTaskDirect = 0;
                uint64_t ldTask = RC24TaskForProc(ldProc, &ldRO,
                    &ldTaskDirect, &ldTaskViaRO);
                uint64_t ldSpace = 0, ldMap = 0, ldThreads = 0, ldBSD = 0;
                BOOL ldTaskOK = RC24KptrOK(ldTask);
                if (ldTaskOK) {
                    RC24ReadPtr(ldTask + RC24B119_TASK_ITK_SPACE, &ldSpace);
                    RC24ReadPtr(ldTask + RC24B119_TASK_MAP, &ldMap);
                    RC24ReadPtr(ldTask + RC24B119_TASK_THREADS, &ldThreads);
                    RC24ReadPtr(ldTask + RC24B119_TASK_BSD_INFO_RO, &ldBSD);
                }
                [self append:[NSString stringWithFormat:
                    @"RC24 launchd: FOUND proc=%#llx pid=1 comm='%s' procRO=%#llx taskViaRO=%#llx taskDirect=%#llx task=%#llx(ok=%d) space=%#llx map=%#llx threadsHead=%#llx bsdInfoRO=%#llx scanned=%d",
                    ldProc, comm, ldRO, ldTaskViaRO, ldTaskDirect, ldTask,
                    ldTaskOK, ldSpace, ldMap, ldThreads, ldBSD, ldScanned]];
                int ldThreadCount = 0;
                if (ldTaskOK && RC24KptrOK(ldThreads)) {
                    uint64_t headAddr = ldTask + RC24B119_TASK_THREADS;
                    uint64_t tcur = ldThreads;
                    for (int i = 0; i < 16 && RC24KptrOK(tcur) && tcur != headAddr; ++i) {
                        uint64_t tro = 0, next = 0;
                        BOOL troOK = RC24ReadPtr(tcur + RC24B119_THREAD_T_TRO, &tro);
                        uint64_t troOwner = 0, troTask = 0;
                        if (troOK) {
                            RC24ReadPtr(tro + RC24B119_THREAD_RO_OWNER, &troOwner);
                            RC24ReadPtr(tro + RC24B119_THREAD_RO_TASK, &troTask);
                        }
                        uint32_t options = 0, ctid = 0, ast = 0;
                        uint64_t kstack = 0;
                        RC24Read32(tcur + RC24B119_THREAD_OPTIONS, &options);
                        RC24Read32(tcur + RC24B119_THREAD_CTID, &ctid);
                        RC24Read32(tcur + RC24B119_THREAD_AST, &ast);
                        RC24ReadPtr(tcur + RC24B119_THREAD_KSTACKPTR, &kstack);
                        BOOL nextOK = RC24ReadPtr(tcur + RC24B119_THREAD_TASK_THREADS, &next);
                        if (i < 4) {
                            [self append:[NSString stringWithFormat:
                                @"RC24 launchd thread[%d]: %#llx tro=%#llx(ok=%d owner=%#llx task=%#llx match=%d) next=%#llx(ok=%d) options=%#x ctid=%u ast=%#x kstack=%#llx",
                                i, tcur, tro, troOK, troOwner, troTask,
                                troTask == ldTask, next, nextOK, options, ctid,
                                ast, kstack]];
                        }
                        if (troOK && troTask == ldTask) ldThreadCount++;
                        if (!nextOK) break;
                        if (next == tcur || next == headAddr) break;
                        tcur = next;
                    }
                    [self append:[NSString stringWithFormat:
                        @"RC24 launchd: thread chain scanned, matchingTaskThreads=%d",
                        ldThreadCount]];
                }
                if (!ldTaskOK || !RC24KptrOK(ldSpace) || !RC24KptrOK(ldThreads)) {
                    ok = NO; failReason = @"launchd proc_ro/task/space/threads chain invalid";
                } else if (ldThreadCount == 0) {
                    ok = NO; failReason = @"launchd has no matching thread";
                }
            } else {
                [self append:[NSString stringWithFormat:
                    @"RC24 launchd: NOT FOUND after scanning=%d", ldScanned]];
                ok = NO; failReason = @"launchd process not found";
            }
        }

        int endStatus = krw_kread_bulk_session_end();
        int deinitStatus = krw_deinit();
        [self append:[NSString stringWithFormat:
            @"bulk_session_end=%d deinit=%d", endStatus, deinitStatus]];
        if (ok && endStatus == KRWStatusOK && deinitStatus == KRWStatusOK) {
            [self appendStage:@"PASS"];
            [self append:@"SAFE READ-ONLY PROBE PASS: self / SpringBoard / launchd chains read; no writes, no RemoteCall, no reboot."];
            [self finish:KRWStatusOK];
        } else {
            [self appendStage:@"FAIL"];
            [self append:[NSString stringWithFormat:
                @"SAFE READ-ONLY PROBE FAIL: %@ (end=%d deinit=%d)",
                failReason, endStatus, deinitStatus]];
            [self finish:KRWStatusVerificationFailed];
        }
    });
}
@end


@interface TerminusSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic) UIWindow *window;
@end

@implementation TerminusSceneDelegate

- (void)scene:(UIScene *)scene
    willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)options
{
    (void)session;
    (void)options;
    if (![scene isKindOfClass:UIWindowScene.class]) return;

    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [TerminusViewController new];
    [self.window makeKeyAndVisible];
}

@end


@interface TerminusAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation TerminusAppDelegate

- (BOOL)application:(UIApplication *)application
    didFinishLaunchingWithOptions:(NSDictionary *)options
{
    (void)options;
    application.idleTimerDisabled = YES;
    return YES;
}

@end


int main(int argc, char *argv[])
{
    @autoreleasepool {
        unsetenv("TERMINUS_PREFLIGHT_ONLY");
        return UIApplicationMain(argc, argv, nil,
            NSStringFromClass(TerminusAppDelegate.class));
    }
}
