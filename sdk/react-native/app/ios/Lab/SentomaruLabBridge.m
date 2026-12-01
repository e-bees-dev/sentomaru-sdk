// Exports SentomaruLab (SentomaruLab.swift) to JS as `NativeModules.SentomaruLab`, the name app/lab/labNative.ts reads.
#import <React/RCTBridgeModule.h>

@interface RCT_EXTERN_MODULE(SentomaruLab, NSObject)

RCT_EXTERN_METHOD(log:(NSString *)tag line:(NSString *)line)
RCT_EXTERN_METHOD(launchFlags:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(readConfig:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)

@end

// Scene lifecycle (see SentomaruRn/Info.plist, UIApplicationSceneManifest). Recent iOS aborts an app without it
// (`UIApplicationEvaluateRuntimeIssueForNoSceneLifecycleAdoption`), and RN 0.76's RCTAppDelegate builds its window without a scene. This scene
// delegate moves the app delegate's root view controller (the React Native one) into a `UIWindow` of the scene and hands URLs
// (`sentomaru-lab://`) to `Linking` once the app is open. A cold-start URL does not reach `Linking.getInitialURL`, which is why the lab's
// hands-free launch uses the `-labauto` / `-labpolicy` arguments. It is Objective-C, in this file, so the linker keeps it: nothing else
// references the class (only the plist names it), and a static pod library drops unreferenced objects.
#import <React/RCTLinkingManager.h>
#import <UIKit/UIKit.h>

@interface SentomaruLabSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation SentomaruLabSceneDelegate

- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)connectionOptions
{
  if (![scene isKindOfClass:[UIWindowScene class]]) return;
  id<UIApplicationDelegate> appDelegate = UIApplication.sharedApplication.delegate;
  UIWindow *legacy = [appDelegate respondsToSelector:@selector(window)] ? [(id)appDelegate window] : nil;
  UIWindow *next = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
  next.rootViewController = legacy.rootViewController;
  legacy.rootViewController = nil;
  legacy.hidden = YES;
  [next makeKeyAndVisible];
  self.window = next;
  if ([appDelegate respondsToSelector:@selector(setWindow:)]) [(id)appDelegate setWindow:next];
  UIOpenURLContext *first = connectionOptions.URLContexts.anyObject;
  if (first != nil) [RCTLinkingManager application:UIApplication.sharedApplication openURL:first.URL options:@{}];
}

- (void)scene:(UIScene *)scene openURLContexts:(NSSet<UIOpenURLContext *> *)URLContexts
{
  UIOpenURLContext *first = URLContexts.anyObject;
  if (first != nil) [RCTLinkingManager application:UIApplication.sharedApplication openURL:first.URL options:@{}];
}

@end
