// 公共：交叉编译工具链（各端原生代码共用）——Xcode 自带 clang 交叉编译 + 安卓 SDK build-tools 里的 lld 链接（gnu / link / darwin 多种格式）。
import { execFileSync } from 'child_process'
import { existsSync, readdirSync } from 'fs'
import { join } from 'path'

/** 安卓 ABI → clang 目标三元组与编译选项（Linux ELF 同样可用：把 android21 换成 linux-gnu） */
export const ABIS = {
  'arm64-v8a': { triple: 'aarch64-linux-android21', flags: ['-mno-outline-atomics'] },
  'armeabi-v7a': { triple: 'armv7a-linux-androideabi21', flags: ['-marm', '-mfloat-abi=softfp'] },
  armeabi: { triple: 'armv7a-linux-androideabi21', flags: ['-marm', '-mfloat-abi=softfp'] },
  x86_64: { triple: 'x86_64-linux-android21', flags: [] },
  x86: { triple: 'i686-linux-android21', flags: ['-mstackrealign'] }
}

/** lld：优先安卓 SDK build-tools 里的；没有则用系统的 ld.lld / lld（Linux：apt install lld） */
export function lldPath() {
  const base = process.env.ANDROID_HOME || '/opt/homebrew/share/android-commandlinetools'
  try {
    const bts = readdirSync(join(base, 'build-tools')).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
    const l = join(base, 'build-tools', bts[bts.length - 1], 'lld')
    if (existsSync(l)) return l
  } catch {}
  for (const n of ['ld.lld', 'lld']) {
    try {
      const p = execFileSync('which', [n], { encoding: 'utf8' }).trim()
      if (p) return p
    } catch {}
  }
  throw new Error('找不到 lld：安装安卓 SDK build-tools，或系统 lld（Linux：apt install lld；macOS：brew install lld）')
}

export function sdk() {
  const lld = lldPath()
  // 与安卓工具链用同一个 JDK（androidTools().javac 所在的 JDK）
  const cands = [process.env.JAVA_HOME, '/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home', '/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home'].filter(Boolean)
  const home = cands.find((h) => existsSync(join(h, 'include', 'jni.h')))
  if (!home) throw new Error('找不到 JDK 的 jni.h')
  return { lld, jni: join(home, 'include', 'jni.h') }
}

export function nativeAvailable() {
  try {
    sdk()
    execFileSync('clang', ['--version'], { stdio: 'ignore' })
    return true
  } catch {
    return false
  }
}

