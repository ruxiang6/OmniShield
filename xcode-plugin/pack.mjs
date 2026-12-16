#!/usr/bin/env node
// 打 SLB-Shield Xcode 插件发布包：dist/SLB-Shield-Xcode插件-<版本>/（Swift 包 + 安装脚本 + 自带加固引擎）与同名 zip
//   用户：解压 → Xcode File → Add Package Dependencies… → Add Local… 选这个目录 → 右键工程 → SLBShieldConnect
import { cpSync, mkdirSync, readFileSync, rmSync } from 'fs'
import { join } from 'path'
import { HERE, engineDir } from './lib.mjs'
import { zipDir } from '../core/cli.mjs'

const ver = JSON.parse(readFileSync(join(HERE, '..', 'package.json'), 'utf8')).version || '1.0.0'
const name = `SLB-Shield-Xcode插件-${ver}`
const out = join(HERE, 'dist', 'stage', name)
rmSync(join(HERE, 'dist'), { recursive: true, force: true })
mkdirSync(join(out, 'slbshield'), { recursive: true })
for (const f of ['Package.swift', 'Plugins', 'install.mjs', 'lib.mjs', 'README.md']) cpSync(join(HERE, f), join(out, f), { recursive: true })
cpSync(join(HERE, 'slbshield', 'run.mjs'), join(out, 'slbshield', 'run.mjs'))
cpSync(await engineDir(), join(out, 'slbshield', 'engine'), { recursive: true })
const zip = join(HERE, 'dist', `${name}.zip`)
zipDir(join(HERE, 'dist', 'stage'), zip) // zip 里带顶层目录 SLB-Shield-Xcode插件-版本/
console.log(`✔ ${zip}`)
