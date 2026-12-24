//
//  AppDelegate.m
//  BenchL
//
//  BenchL root scene: single BenchLViewController, no tab bar.
//

#import "SceneDelegate.h"
#import "ViewController.h"

@implementation SceneDelegate

- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)connectionOptions {
    (void)session;
    (void)connectionOptions;
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    UIWindowScene *ws = (UIWindowScene *)scene;
    self.window = [[UIWindow alloc] initWithWindowScene:ws];
    self.window.rootViewController = [[BenchLViewController alloc] init];
    [self.window makeKeyAndVisible];
}

- (void)sceneDidDisconnect:(UIScene *)scene { (void)scene; }
- (void)sceneDidBecomeActive:(UIScene *)scene { (void)scene; }
- (void)sceneWillResignActive:(UIScene *)scene { (void)scene; }
- (void)sceneWillEnterForeground:(UIScene *)scene { (void)scene; }
- (void)sceneDidEnterBackground:(UIScene *)scene { (void)scene; }

@end
