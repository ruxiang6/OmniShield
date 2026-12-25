// 外部 OBB 扩展包加密（GM-080）：/sdcard/Android/obb/<包名>/main|patch.<版本号>.<包名>.obb
//   UE（默认打包方式）/ Unity（Split Application Binary）/ 自研引擎把游戏数据放在 OBB 里，OBB 本身是不加密的 zip，任何人都能从手机里拷出来解开。
//   做法：加固时把 OBB 整个原地加密（大小不变：应用市场与 UE / Unity 都按文件大小校验 OBB），密钥与资源加密同源（ek ‖ 每个文件的随机数）；
//   运行时应用只读打开这个文件名时，原生核心登记 fd，read / pread / pread64 / mmap / fread 读到时按「文件内偏移」解密，不落盘。
//   输出：加固包旁边的 <输出名>-obb/ 目录，文件名不变，按原方式上传 / 下发。
import { closeSync, existsSync, fstatSync, mkdirSync, openSync, readSync, writeSync } from 'fs'
import { basename } from 'path'
import { uaXor } from './unity.mjs'

const NAME = /^(main|patch)\.(\d+)\.([A-Za-z][\w.]*)\.obb$/

/** 校验 OBB 文件名：返回 { kind, version, pkg } 或 null */
export function parseObbName(file) {
  const m = NAME.exec(basename(file))
  return m ? { kind: m[1], version: +m[2], pkg: m[3] } : null
}

/** 流式原地加密（src → dst，大小不变）：按文件内偏移生成密钥流，与原生核心解密一致；返回字节数 */
export function sealObb(src, dst, kp, chunk = 4 << 20) {
  const fi = openSync(src, 'r')
  const fo = openSync(dst, 'w')
  const buf = Buffer.alloc(chunk)
  let off = 0
  try {
    const size = fstatSync(fi).size
    while (off < size) {
      const n = readSync(fi, buf, 0, Math.min(chunk, size - off), off)
      if (n <= 0) break
      writeSync(fo, uaXor(kp, buf.subarray(0, n), off))
      off += n
    }
  } finally {
    closeSync(fi)
    closeSync(fo)
  }
  return off
}

/** OBB 输出目录：<输出 APK 去掉 .apk>-obb */
export const obbOutDir = (outApk) => `${outApk.replace(/\.apk$/i, '')}-obb`

export function ensureObbDir(dir) {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true })
  return dir
}
