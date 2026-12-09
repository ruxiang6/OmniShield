// 虚拟定位测试 App：参数 delegate（代理回调）/ live（iOS 17 CLLocationUpdate）/ property（manager.location）/ track（持续输出，测瞬移）
import UIKit
import CoreLocation
setvbuf(stdout, nil, _IONBF, 0)
final class D: NSObject, CLLocationManagerDelegate {
  func locationManager(_ m: CLLocationManager, didUpdateLocations l: [CLLocation]) {
    guard let x = l.last else { return }
    print("DELEGATE \(x.coordinate.latitude),\(x.coordinate.longitude) sim=\(x.sourceInformation?.isSimulatedBySoftware ?? false)")
  }
  func locationManager(_ m: CLLocationManager, didFailWithError e: Error) { print("ERR \(e)") }
}
let mode = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "delegate"
let m = CLLocationManager()
let d = D()
m.delegate = d
m.requestWhenInUseAuthorization()
if mode == "live" {
  Task {
    for try await u in CLLocationUpdate.liveUpdates() {
      if let l = u.location { print("LIVE \(l.coordinate.latitude),\(l.coordinate.longitude) sim=\(l.sourceInformation?.isSimulatedBySoftware ?? false)") }
    }
  }
} else if mode == "property" {
  m.startUpdatingLocation()
  DispatchQueue.main.asyncAfter(deadline: .now() + 2) { if let l = m.location { print("PROPERTY \(l.coordinate.latitude),\(l.coordinate.longitude)") } }
} else { m.startUpdatingLocation() }
let secs = mode == "track" ? 14.0 : 6.0
DispatchQueue.main.asyncAfter(deadline: .now() + secs) { print("DONE"); exit(0) }
RunLoop.main.run()
