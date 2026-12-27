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
        @"Terminus - STAGE 2 READ-ONLY\n%@ / %@\n\nkrw_init + kernel header read only. No write tests. Tap RUN READ TEST.\n",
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
    [self appendStage:@"1/2  Initialize"];
    [self append:@"Stage 2 read-only: krw_init, then bulk read of the kernel Mach-O header. No public write calls or probes."];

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
        [self setRunTitle:@"READING"];
        [self appendStage:@"2/2  Read-only kernel header test"];
        [self append:[NSString stringWithFormat:
            @"krw_init OK\nkernelBase=%#llx\nkernelSlide=%#llx\ncapabilities=%#llx\nprimitiveReadSize=%zu sourceGuardSize=%zu bulkReadWindow=%zu\nreversibleScratch=%#llx scratchSize=%zu",
            info.kernelBase, info.kernelSlide, info.capabilities,
            info.primitiveReadSize, info.sourceGuardSize,
            info.bulkReadWindowSize, info.reversibleScratchBase,
            info.reversibleScratchSize]];
        [self append:@"Opening acknowledged host_statistics64 bulk session (read-only API; internal cache-pointer plumbing only)."];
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
        uint64_t header = 0;
        int readStatus = krw_kreadbuf(info.kernelBase, &header, sizeof(header));
        NSString *readError = [krw_last_error() copy];
        BOOL headerOK = readStatus == KRWStatusOK &&
            (uint32_t)header == 0xfeedfacfU;
        [self append:[NSString stringWithFormat:
            @"kreadbuf(kernelBase, 8) status=%d value=%#llx (low32=%#x expected=0xfeedfacf) error=%@",
            readStatus, header, (uint32_t)header, readError ?: @""]];
        int endStatus = krw_kread_bulk_session_end();
        NSString *endError = [krw_last_error() copy];
        int deinitStatus = krw_deinit();
        NSString *deinitError = [krw_last_error() copy];
        [self append:[NSString stringWithFormat:
            @"bulk_session_end=%d %@\ndeinit=%d %@",
            endStatus, endError ?: @"", deinitStatus, deinitError ?: @""]];
        if (headerOK && endStatus == KRWStatusOK) {
            [self appendStage:@"PASS"];
            [self append:[NSString stringWithFormat:
                @"READ-ONLY PASS: kernel Mach-O header qword=%#llx (magic=%#x) read at %#llx.",
                header, (uint32_t)header, info.kernelBase]];
            [self finish:KRWStatusOK];
        } else {
            [self appendStage:@"FAIL"];
            [self append:[NSString stringWithFormat:
                @"READ-ONLY FAIL: readStatus=%d header=%#llx endStatus=%d deinit=%d",
                readStatus, header, endStatus, deinitStatus]];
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
