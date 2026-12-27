#import "krw.h"

#import <UIKit/UIKit.h>
#import <sys/sysctl.h>
#import <stdlib.h>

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
        @"Terminus - STAGE 3 WRITE TEST\n%@ / %@\n\nOne qword write + readback + restore in reversibleScratch only. Tap RUN WRITE TEST.\n",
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
    [self.runButton setTitle:@"RUN WRITE TEST" forState:UIControlStateNormal];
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
    [self.runButton setTitle:@"INITIALIZING" forState:UIControlStateNormal];
    [self appendStage:@"1/3  Initialize"];
    [self append:@"Stage 3: krw_init + one qword write/readback/restore inside reversibleScratch only."];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        krw_log_block_t logger = ^(NSString *line) {
            [self appendLog:line];
        };
        int status = krw_init(logger);
        if (status == KRWStatusSlideStaged) {
            [self append:@"KASLR slide staged; calling krw_init again to finish initialization."];
            status = krw_init(logger);
        }
        if (status != KRWStatusOK) {
            [self appendStage:@"FAIL"];
            [self append:krw_last_error() ?: @"krw_init failed."];
            [self finish:status];
            return;
        }
        KRWInfo info = krw_info();
        uint64_t target = info.reversibleScratchBase;
        if (target == 0 || info.reversibleScratchSize < sizeof(uint64_t)) {
            [self appendStage:@"FAIL"];
            [self append:[NSString stringWithFormat:
                @"reversibleScratch unavailable base=%#llx size=%zu",
                target, info.reversibleScratchSize]];
            krw_deinit();
            [self finish:KRWStatusNotReady];
            return;
        }
        [self setRunTitle:@"TESTING"];
        [self appendStage:@"2/3  Open acknowledged bulk session"];
        [self append:[NSString stringWithFormat:
            @"krw_init OK\nkernelBase=%#llx\nkernelSlide=%#llx\ncapabilities=%#llx\nreversibleScratch=%#llx scratchSize=%zu\ntarget=%#llx (inside reserved reversibleScratch only)",
            info.kernelBase, info.kernelSlide, info.capabilities,
            target, info.reversibleScratchSize, target]];

        int beginStatus = krw_kread_bulk_session_begin();
        if (beginStatus != KRWStatusOK) {
            NSString *beginError = [krw_last_error() copy];
            int deinitStatus = krw_deinit();
            [self appendStage:@"FAIL"];
            [self append:[NSString stringWithFormat:
                @"bulk_session_begin failed status=%d: %@\ndeinit=%d %@",
                beginStatus, beginError ?: @"unknown", deinitStatus,
                krw_last_error() ?: @""]];
            [self finish:beginStatus];
            return;
        }

        [self appendStage:@"3/3  Qword write / readback / restore"];
        uint64_t baseline = 0;
        int baseReadStatus = krw_kreadbuf(target, &baseline, sizeof(baseline));
        [self append:[NSString stringWithFormat:
            @"baseline kreadbuf(%#llx) status=%d value=%#llx error=%@",
            target, baseReadStatus, baseline, krw_last_error() ?: @""]];
        if (baseReadStatus != KRWStatusOK) {
            int endStatus = krw_kread_bulk_session_end();
            int deinitStatus = krw_deinit();
            [self appendStage:@"FAIL"];
            [self append:[NSString stringWithFormat:
                @"baseline read failed; no write issued. end=%d deinit=%d", endStatus, deinitStatus]];
            [self finish:baseReadStatus];
            return;
        }

        uint64_t testValue = 0x5354414745333231ULL; // ASCII-ish marker
        if (testValue == baseline) testValue ^= 0x0101010101010101ULL;
        [self append:[NSString stringWithFormat:
            @"writing test qword=%#llx to reversibleScratch (%#llx)", testValue, target]];
        int writeStatus = krw_kwritebuf(target, &testValue, sizeof(testValue));
        NSString *writeError = [krw_last_error() copy];
        [self append:[NSString stringWithFormat:
            @"kwritebuf status=%d error=%@", writeStatus, writeError ?: @""]];

        uint64_t observed = 0;
        int readStatus = krw_kreadbuf(target, &observed, sizeof(observed));
        BOOL writeOK = writeStatus == KRWStatusOK && readStatus == KRWStatusOK &&
            observed == testValue;
        [self append:[NSString stringWithFormat:
            @"readback status=%d value=%#llx expected=%#llx match=%d error=%@",
            readStatus, observed, testValue, observed == testValue,
            krw_last_error() ?: @""]];

        [self append:[NSString stringWithFormat:
            @"restoring baseline qword=%#llx", baseline]];
        int restoreStatus = krw_kwritebuf(target, &baseline, sizeof(baseline));
        NSString *restoreError = [krw_last_error() copy];
        uint64_t observedRestore = 0;
        int restoreReadStatus = krw_kreadbuf(target, &observedRestore, sizeof(observedRestore));
        BOOL restoreOK = restoreStatus == KRWStatusOK &&
            restoreReadStatus == KRWStatusOK && observedRestore == baseline;
        [self append:[NSString stringWithFormat:
            @"restore kwritebuf status=%d error=%@\nrestore readback status=%d value=%#llx expected=%#llx match=%d",
            restoreStatus, restoreError ?: @"", restoreReadStatus,
            observedRestore, baseline, observedRestore == baseline]];

        int endStatus = krw_kread_bulk_session_end();
        NSString *endError = [krw_last_error() copy];
        int deinitStatus = krw_deinit();
        NSString *deinitError = [krw_last_error() copy];
        [self append:[NSString stringWithFormat:
            @"bulk_session_end=%d %@\ndeinit=%d %@",
            endStatus, endError ?: @"", deinitStatus, deinitError ?: @""]];

        if (writeOK && restoreOK && endStatus == KRWStatusOK && deinitStatus == KRWStatusOK) {
            [self appendStage:@"PASS"];
            [self append:[NSString stringWithFormat:
                @"WRITE TEST PASS: reversibleScratch %#llx baseline=%#llx wrote=%#llx readback=%#llx restored=%#llx; session ended cleanly.",
                target, baseline, testValue, observed, observedRestore]];
            [self finish:KRWStatusOK];
        } else {
            [self appendStage:@"FAIL"];
            [self append:[NSString stringWithFormat:
                @"WRITE TEST FAIL: writeOK=%d restoreOK=%d end=%d deinit=%d target=%#llx baseline=%#llx test=%#llx observed=%#llx restoredObserved=%#llx",
                writeOK, restoreOK, endStatus, deinitStatus, target,
                baseline, testValue, observed, observedRestore]];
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
