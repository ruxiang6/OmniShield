import UIKit
@main
class AppDelegate: UIResponder, UIApplicationDelegate {
  var window: UIWindow?
  func application(_ a: UIApplication, didFinishLaunchingWithOptions o: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
    window = UIWindow(frame: UIScreen.main.bounds)
    let vc = UIViewController(); let l = UILabel(frame: CGRect(x: 20, y: 80, width: 340, height: 60)); l.numberOfLines = 0
    let oh = OcHelper(); l.text = "XCDEMO sign=\(Signer.sign("ORD-1", 199.99)) c=\(c_mix(41)) oc=\(OcHelper.greet("鸿蒙")) pay=\(oh.checksumPayment(1234)) so=\(oh.signOrder("A1")) \(runVault())"; l.accessibilityIdentifier = "out"; print(l.text ?? ""); fflush(stdout)
    vc.view.backgroundColor = .white; vc.view.addSubview(l); window?.rootViewController = vc; window?.makeKeyAndVisible(); return true
  }
}
