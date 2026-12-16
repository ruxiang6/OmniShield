// swift-tools-version: 5.9
// SLB-Shield Xcode 插件：在 Xcode 里添加本包（File → Add Package Dependencies… → Add Local… 选本目录，或填仓库地址），
// 然后在项目导航栏右键工程 → 「SLBShieldConnect」接入加固 /「SLBShieldRemove」移除。接入后 Release 构建（Product → Archive）自动加固。
import PackageDescription

let write = PluginPermission.writeToPackageDirectory(reason: "在工程目录放入 slbshield/（加固引擎、编译器包装与配置），并只在 project.pbxproj 的 Release 配置里加入编译设置；移除时还原")

let package = Package(
    name: "SLBShield",
    products: [
        .plugin(name: "SLBShieldConnect", targets: ["SLBShieldConnect"]),
        .plugin(name: "SLBShieldRemove", targets: ["SLBShieldRemove"]),
    ],
    targets: [
        .plugin(name: "SLBShieldConnect", capability: .command(intent: .custom(verb: "slbshield-connect", description: "SLB-Shield：接入加固（Release 构建自动加固：Swift / ObjC / C 编译器级混淆 + 字符串加密 + 运行时防护）"), permissions: [write])),
        .plugin(name: "SLBShieldRemove", capability: .command(intent: .custom(verb: "slbshield-remove", description: "SLB-Shield：移除加固（还原编译设置）"), permissions: [write])),
    ]
)
