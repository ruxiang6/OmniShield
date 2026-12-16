// SLB-Shield Xcode 命令插件：移除加固（还原 project.pbxproj 里加的编译设置）
// 实际工作由本包里的 install.mjs 完成（与命令行 / 客户端同一份代码），这里只负责找到 node 并调用
import Foundation
import PackagePlugin

@main
struct SLBShieldRemove: CommandPlugin {
    func performCommand(context: PluginContext, arguments: [String]) async throws {
        try runInstall(dir: context.package.directory.string, remove: true)
    }
}

#if canImport(XcodeProjectPlugin)
import XcodeProjectPlugin

extension SLBShieldRemove: XcodeCommandPlugin {
    func performCommand(context: XcodePluginContext, arguments: [String]) throws {
        try runInstall(dir: context.xcodeProject.directory.string, remove: true)
    }
}
#endif

struct ShieldError: Error, CustomStringConvertible {
    let description: String
}

func runInstall(dir: String, remove: Bool) throws {
    // 本包根目录：Plugins/SLBShieldRemove/plugin.swift 往上两级
    let pkg = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let script = pkg.appendingPathComponent("install.mjs").path
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    var nodes = ["/opt/homebrew/bin/node", "/usr/local/bin/node", "/Applications/DevEco-Studio.app/Contents/tools/node/bin/node"]
    if let env = ProcessInfo.processInfo.environment["SLBSHIELD_NODE"] { nodes.insert(env, at: 0) }
    if let nvm = try? FileManager.default.contentsOfDirectory(atPath: home + "/.nvm/versions/node") { nodes += nvm.sorted().reversed().map { home + "/.nvm/versions/node/" + $0 + "/bin/node" } }
    guard let node = nodes.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
        throw ShieldError(description: "SLB-Shield：找不到 Node.js（请安装 Node 20+，如 brew install node）")
    }
    let p = Process()
    p.executableURL = URL(fileURLWithPath: node)
    p.arguments = [script, dir] + (remove ? ["--remove"] : [])
    let out = Pipe()
    p.standardOutput = out
    p.standardError = out
    try p.run()
    let data = out.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    let text = String(decoding: data, as: UTF8.self)
    print(text)
    if p.terminationStatus != 0 {
        Diagnostics.error("SLB-Shield：" + text.trimmingCharacters(in: .whitespacesAndNewlines))
        throw ShieldError(description: text)
    }
    Diagnostics.remark(remove ? "SLB-Shield：已移除，编译设置已还原" : "SLB-Shield：已接入。Product → Archive（Release）即自动加固；配置见工程目录 slbshield/config.json")
}
