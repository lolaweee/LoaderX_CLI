// app.m — entry point + AppDelegate. LXVC dari loader.m dipasang sebagai root.
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

@interface LXVC : UIViewController
@end

static void lx_crash_handler(NSException *e) {
    @try {
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *dir = [docs stringByAppendingPathComponent:@"LoaderX"];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir
                                  withIntermediateDirectories:YES attributes:nil error:NULL];
        NSString *txt = [NSString stringWithFormat:
            @"exception: %@\nreason: %@\ncallStack:\n%@\n",
            e.name, e.reason,
            [e.callStackSymbols componentsJoinedByString:@"\n"]];
        [txt writeToFile:[dir stringByAppendingPathComponent:@"crash.txt"]
              atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    } @catch (NSException *ignored) {}
}

static void lx_install_crash_handler(void) {
    NSSetUncaughtExceptionHandler(&lx_crash_handler);
}

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation AppDelegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)opts {
    lx_install_crash_handler();
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    UIViewController *root = nil;
    @try {
        root = [[LXVC alloc] init];
    } @catch (NSException *e) {
        NSLog(@"[app] LXVC init gagal: %@", e.reason);
    }
    if (!root) {
        UIViewController *fb = [UIViewController new];
        fb.view.backgroundColor = [UIColor blackColor];
        UILabel *l = [[UILabel alloc] initWithFrame:fb.view.bounds];
        l.text = @"LoaderX gagal start";
        l.textColor = [UIColor whiteColor];
        l.textAlignment = NSTextAlignmentCenter;
        l.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        [fb.view addSubview:l];
        root = fb;
    }
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:root];
    nav.navigationBar.barStyle = UIBarStyleBlack;
    self.window.rootViewController = nav;
    [self.window makeKeyAndVisible];
    return YES;
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, @"AppDelegate");
    }
}
