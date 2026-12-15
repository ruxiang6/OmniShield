// ArkTS ↔ C/C++（NAPI）调用层防护：
//   1. 接口名混淆：原生模块注册的接口名（napi_property_descriptor / napi_set_named_property / napi_create_function / DECLARE_NAPI_*）、
//      types/lib*/index.d.ts 与 ArkTS 调用处（默认导入 m.x、按名导入 { x }、再导出 export { x } from）同步改成随机名。
//      ArkTS 里有无法确认的用法（模块对象被当值传递、m['x']、动态 import、export *）时，该库整体不改名，保证调用不断。
//   2. 桥接层 hook 检测（原生侧）：本库对 napi_* 的导入槽（.got.plt）必须指向系统 libace_napi.z.so（PLT / GOT hook），
//      napi_* 函数入口内存字节与磁盘文件一致（inline hook / 断点）；本库自身可执行段与磁盘一致（代码被改 / 下断点）。
//   3. 结果交给 ArkTS 防护：通过链接期 --wrap=napi_module_register 在模块导出对象上加一个随机名的隐藏接口，
//      防护在每轮检测时调用，命中按「注入」检测的处置执行；防护够不到的库（在 HAR / HSP 里），策略为 exit 时由原生侧自行终止。
// 只做检测与上报，不 hook 系统库、不改 .abc（华为 K 类规则）。
import { existsSync, readFileSync, writeFileSync } from 'fs'
import { randomBytes } from 'crypto'
import { dirname, join, relative } from 'path'
import { lex as cLex } from '../../core/c-obfuscate/lex.mjs'

const letters = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
const alnum = letters + '0123456789'
function randName(taken) {
  for (;;) {
    const b = randomBytes(12)
    const n = 6 + (b[0] % 4)
    let s = letters[b[1] % 52]
    for (let i = 2; i < n + 1; i++) s += alnum[b[i] % 62]
    if (!taken.has(s)) {
      taken.add(s)
      return s
    }
  }
}

/** d.ts 里可改名的顶层导出（const / let / var / function；class / interface / type 不动） */
function dtsExports(text) {
  const out = new Set()
  for (const m of text.matchAll(/^\s*export\s+(?:declare\s+)?(?:const|let|var|function)\s+([A-Za-z_$][\w$]*)/gm)) out.add(m[1])
  return out
}

/** C/C++ 源码中注册接口名的字符串字面量位置（只认注册语境，注释与其它用途的同名字符串不动） */
function cRegistrations(src, names) {
  const { masked, strings } = cLex(src, 'objc')
  const hits = []
  for (const s of strings) {
    if (s.kind !== 'c') continue
    const body = src.slice(s.start + 1, s.end - 1)
    if (!names.has(body)) continue
    const before = masked.slice(Math.max(0, s.start - 160), s.start)
    if (/(\{\s*|napi_set_named_property\s*\([^;{}]*,\s*|napi_create_function\s*\(\s*[\w.>-]+\s*,\s*|DECLARE_NAPI_\w+\s*\(\s*)$/.test(before)) hits.push({ start: s.start, end: s.end, name: body })
  }
  return hits
}

function applyEdits(src, edits) {
  let out = src
  for (const e of [...edits].sort((a, b) => b.start - a.start)) out = out.slice(0, e.start) + e.text + out.slice(e.end)
  return out
}

/** ArkTS 文件里对各原生库的引用：返回 { edits, unsafe:Set<库>, used:Set<库> } */
function arktsUses(ts, f, renameOf) {
  const edits = []
  const unsafe = new Set()
  const used = new Set()
  if (!/\.so['"]/.test(f.src)) return { edits, unsafe, used }
  const sf = ts.createSourceFile(f.path, f.src, ts.ScriptTarget.Latest, true, f.path.endsWith('.ets') ? (ts.ScriptKind.ETS ?? ts.ScriptKind.TS) : ts.ScriptKind.TS)
  const bindings = new Map() // 局部名 → 库
  const spec = (el, lib, exported) => {
    const orig = (el.propertyName || el.name).text
    const nn = renameOf(lib, orig)
    if (nn) edits.push({ start: el.getStart(), end: el.end, text: `${nn} as ${el.name.text}` })
  }
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier) && renameOf.has(st.moduleSpecifier.text)) {
      const lib = st.moduleSpecifier.text
      used.add(lib)
      const c = st.importClause
      if (!c) continue
      if (c.name) bindings.set(c.name.text, lib)
      if (c.namedBindings) {
        if (ts.isNamespaceImport(c.namedBindings)) bindings.set(c.namedBindings.name.text, lib)
        else for (const el of c.namedBindings.elements) spec(el, lib)
      }
    } else if (ts.isExportDeclaration(st) && st.moduleSpecifier && ts.isStringLiteral(st.moduleSpecifier) && renameOf.has(st.moduleSpecifier.text)) {
      const lib = st.moduleSpecifier.text
      used.add(lib)
      if (!st.exportClause || !ts.isNamedExports(st.exportClause)) unsafe.add(lib)
      else for (const el of st.exportClause.elements) spec(el, lib)
    }
  }
  const visit = (n) => {
    // 动态 import('libx.so')、require 之类：无法追踪，整库不改名
    if (ts.isCallExpression(n) && n.arguments.length && ts.isStringLiteralLike(n.arguments[0]) && renameOf.has(n.arguments[0].text) && (n.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(n.expression) && n.expression.text === 'require'))) unsafe.add(n.arguments[0].text)
    if (ts.isIdentifier(n) && bindings.has(n.text)) {
      const lib = bindings.get(n.text)
      const p = n.parent
      const inImport = p && (ts.isImportClause(p) || ts.isNamespaceImport(p))
      if (!inImport) {
        if (p && ts.isPropertyAccessExpression(p) && p.expression === n) {
          const nn = renameOf(lib, p.name.text)
          if (nn) edits.push({ start: p.name.getStart(), end: p.name.end, text: nn })
        } else if (p && ts.isPropertyAccessExpression(p) && p.name === n) {
          // obj.m（m 只是属性名，与导入同名）：不相干
        } else if (p && (ts.isVariableDeclaration(p) || ts.isParameter(p) || ts.isFunctionDeclaration(p) || ts.isPropertyDeclaration(p) || ts.isPropertyAssignment(p) || ts.isMethodDeclaration(p)) && p.name === n) {
          // 同名的局部声明会遮蔽导入：保守起见整库不改名
          if (!ts.isPropertyAssignment(p) && !ts.isPropertyDeclaration(p) && !ts.isMethodDeclaration(p)) unsafe.add(lib)
        } else unsafe.add(lib) // 模块对象被当值使用（传参、m['x']、typeof m 等）
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { edits, unsafe, used }
}

/** 原生侧检测代码（每个原生模块目录一份，编进该目录下的每个共享库） */
function nativeCode({ hidden, exitOnHit, key }) {
  const enc = (s) => [...Buffer.from(s + '\0')].map((b, i) => b ^ key ^ ((i * 13) & 255)).join(', ')
  return `// SLB-Shield NAPI 调用层防护（自动生成）：桥接层 hook 检测 + 本库代码段完整性，结果经隐藏接口交给 ArkTS 防护
//   1. 本库对 napi_* 的导入槽（.got.plt / GOT）必须指向系统 libace_napi.z.so 的代码段（PLT / GOT hook 会改成别处）
//   2. 这些 napi_* 函数入口 16 字节：内存与磁盘文件一致（inline hook 会改成跳转，下断点会改成断点指令）
//   3. 本库自身可执行段：内存与磁盘文件一致
#include "napi/native_api.h"
#include <elf.h>
#include <link.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern "C" void __real_napi_module_register(napi_module *mod);

namespace {
const volatile unsigned char kMaps[] = {${enc('/proc/self/maps')}};
const volatile unsigned char kNapiLib[] = {${enc('libace_napi.z.so')}};
const volatile unsigned char kPrefix[] = {${enc('napi_')}};
const unsigned char kKey = ${key};

void dec(char *out, const volatile unsigned char *in, size_t cap) {
  for (size_t i = 0; i < cap; i++) {
    out[i] = (char)(in[i] ^ kKey ^ ((i * 13) & 255));
    if (out[i] == 0) return;
  }
  out[cap - 1] = 0;
}

struct Seg {
  uintptr_t lo;
  uintptr_t hi;
  unsigned long off;
  char *path;
};

struct Maps {
  char *buf = nullptr;
  Seg *segs = nullptr;
  int n = 0;
  ~Maps() {
    free(buf);
    free(segs);
  }
};

// 读 /proc/self/maps，只留可执行且有文件路径的映射
bool loadMaps(Maps &m) {
  char path[32];
  dec(path, kMaps, sizeof(path));
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  size_t cap = 1 << 16, len = 0;
  m.buf = (char *)malloc(cap);
  for (;;) {
    if (len + 4096 >= cap) {
      cap <<= 1;
      char *nb = (char *)realloc(m.buf, cap);
      if (nb == nullptr) break;
      m.buf = nb;
    }
    ssize_t r = read(fd, m.buf + len, cap - len - 1);
    if (r <= 0) break;
    len += (size_t)r;
  }
  close(fd);
  m.buf[len] = 0;
  int lines = 1;
  for (size_t i = 0; i < len; i++) lines += m.buf[i] == '\\n';
  m.segs = (Seg *)calloc((size_t)lines, sizeof(Seg));
  char *p = m.buf;
  while (p && *p) {
    char *nl = strchr(p, '\\n');
    if (nl) *nl = 0;
    char *q = p;
    uintptr_t lo = (uintptr_t)strtoull(q, &q, 16);
    uintptr_t hi = (uintptr_t)strtoull(q + 1, &q, 16);
    while (*q == ' ') q++;
    bool x = q[0] && q[1] && q[2] == 'x';
    q += 4;
    unsigned long off = strtoul(q, &q, 16);
    char *slash = strchr(q, '/');
    if (x && slash) m.segs[m.n++] = Seg{lo, hi, off, slash};
    p = nl ? nl + 1 : nullptr;
  }
  return true;
}

const Seg *segOf(const Maps &m, uintptr_t a) {
  for (int i = 0; i < m.n; i++)
    if (a >= m.segs[i].lo && a < m.segs[i].hi) return &m.segs[i];
  return nullptr;
}

bool endsWith(const char *s, const char *t) {
  size_t a = strlen(s), b = strlen(t);
  return a >= b && strcmp(s + a - b, t) == 0 && (a == b || s[a - b - 1] == '/');
}

// 内存 [a, a+n) 与该映射对应的磁盘文件内容比较：1 不同，0 相同，-1 读不了（跳过）
int diskDiff(const Seg *s, uintptr_t a, size_t n) {
  int fd = open(s->path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  unsigned char buf[4096];
  int res = 0;
  size_t done = 0;
  while (done < n && res == 0) {
    size_t k = n - done < sizeof(buf) ? n - done : sizeof(buf);
    ssize_t r = pread(fd, buf, k, (off_t)(a + done - s->lo + s->off));
    if (r != (ssize_t)k) {
      res = done == 0 ? -1 : 0;
      break;
    }
    if (memcmp(buf, (const void *)(a + done), k) != 0) res = 1;
    done += k;
  }
  close(fd);
  return res;
}

struct Self {
  uintptr_t base = 0;
  const ElfW(Phdr) *ph = nullptr;
  int phn = 0;
};

void anchor() {}

int findSelf(struct dl_phdr_info *info, size_t, void *data) {
  Self *s = (Self *)data;
  uintptr_t a = (uintptr_t)&anchor;
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const ElfW(Phdr) &p = info->dlpi_phdr[i];
    if (p.p_type == PT_LOAD && a >= info->dlpi_addr + p.p_vaddr && a < info->dlpi_addr + p.p_vaddr + p.p_memsz) {
      s->base = info->dlpi_addr;
      s->ph = info->dlpi_phdr;
      s->phn = info->dlpi_phnum;
      return 1;
    }
  }
  return 0;
}

char gState[256];

void add(const char *kind, const char *name) {
  size_t l = strlen(gState);
  if (l + strlen(kind) + strlen(name) + 3 >= sizeof(gState)) return;
  if (l) strcat(gState, ";");
  strcat(gState, kind);
  strcat(gState, name);
}

void scan() {
  Maps m;
  if (!loadMaps(m)) return;
  char napiLib[32], prefix[8];
  dec(napiLib, kNapiLib, sizeof(napiLib));
  dec(prefix, kPrefix, sizeof(prefix));
  Self self;
  dl_iterate_phdr(findSelf, &self);
  if (self.ph == nullptr) return;
  gState[0] = 0;
  // 本库可执行段
  for (int i = 0; i < self.phn; i++) {
    const ElfW(Phdr) &p = self.ph[i];
    if (p.p_type != PT_LOAD || !(p.p_flags & PF_X)) continue;
    uintptr_t a = self.base + p.p_vaddr, e = a + p.p_filesz;
    while (a < e) {
      const Seg *s = segOf(m, a);
      if (s == nullptr) break;
      uintptr_t end = s->hi < e ? s->hi : e;
      if (diskDiff(s, a, end - a) == 1) {
        add("text", "");
        break;
      }
      a = end;
    }
  }
  // napi_* 导入槽
  const ElfW(Dyn) *dyn = nullptr;
  for (int i = 0; i < self.phn; i++)
    if (self.ph[i].p_type == PT_DYNAMIC) dyn = (const ElfW(Dyn) *)(self.base + self.ph[i].p_vaddr);
  if (dyn == nullptr) return;
  uintptr_t symtab = 0, strtab = 0, jmprel = 0, pltsz = 0, rela = 0, relasz = 0;
  for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; d++) {
    uintptr_t v = (uintptr_t)d->d_un.d_ptr;
    if (d->d_tag == DT_SYMTAB) symtab = v;
    else if (d->d_tag == DT_STRTAB) strtab = v;
    else if (d->d_tag == DT_JMPREL) jmprel = v;
    else if (d->d_tag == DT_PLTRELSZ) pltsz = v;
    else if (d->d_tag == DT_RELA) rela = v;
    else if (d->d_tag == DT_RELASZ) relasz = v;
  }
  // 有的加载器把动态段里的地址改成了绝对地址，有的没有
  auto abs = [&](uintptr_t v) { return v != 0 && v < self.base ? self.base + v : v; };
  symtab = abs(symtab);
  strtab = abs(strtab);
  jmprel = abs(jmprel);
  rela = abs(rela);
  if (!symtab || !strtab) return;
  int hits = 0;
  const uintptr_t tabs[2][2] = {{jmprel, pltsz}, {rela, relasz}};
  for (int t = 0; t < 2; t++) {
    if (!tabs[t][0]) continue;
    const ElfW(Rela) *r = (const ElfW(Rela) *)tabs[t][0];
    size_t cnt = tabs[t][1] / sizeof(ElfW(Rela));
    for (size_t i = 0; i < cnt && hits < 4; i++) {
#if defined(__aarch64__)
      unsigned type = ELF64_R_TYPE(r[i].r_info);
      if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT) continue;
#elif defined(__x86_64__)
      unsigned type = ELF64_R_TYPE(r[i].r_info);
      if (type != R_X86_64_JUMP_SLOT && type != R_X86_64_GLOB_DAT) continue;
#else
      continue;
#endif
      const ElfW(Sym) *sym = (const ElfW(Sym) *)symtab + ELF64_R_SYM(r[i].r_info);
      const char *name = (const char *)strtab + sym->st_name;
      if (strncmp(name, prefix, 5) != 0 || ELF64_ST_TYPE(sym->st_info) == STT_OBJECT) continue;
      uintptr_t target = *(const uintptr_t *)(self.base + r[i].r_offset);
      if (target == 0) continue;
      const Seg *s = segOf(m, target);
      if (s == nullptr || !endsWith(s->path, napiLib)) {
        add("got:", name);
        hits++;
      } else if (target + 16 <= s->hi && diskDiff(s, target, 16) == 1) {
        add("inline:", name);
        hits++;
      }
    }
  }
}

napi_value slbState(napi_env env, napi_callback_info) {
  scan();
  napi_value r = nullptr;
  napi_create_string_utf8(env, gState, NAPI_AUTO_LENGTH, &r);
  return r;
}

napi_addon_register_func gOrig = nullptr;

napi_value slbInit(napi_env env, napi_value exports) {
  napi_value r = gOrig != nullptr ? gOrig(env, exports) : exports;
  napi_value fn = nullptr;
  if (napi_create_function(env, nullptr, 0, slbState, nullptr, &fn) == napi_ok) napi_set_named_property(env, r != nullptr ? r : exports, "${hidden}", fn);
  return r;
}

__attribute__((constructor(102))) void slbNapiScan() {
  scan();${exitOnHit ? '\n  if (gState[0] != 0) _exit(134);' : ''}
}
} // namespace

extern "C" void __wrap_napi_module_register(napi_module *mod) {
  if (mod != nullptr && gOrig == nullptr) {
    gOrig = mod->nm_register_func;
    mod->nm_register_func = slbInit;
  }
  __real_napi_module_register(mod);
}
`
}

/**
 * root：加固工作目录；files：ArkTS 文件（{ path, src }，原地修改 src）；guard：{ rel, file } 或 null；
 * 返回 { renamed: [{ lib, names }], skipped: [{ lib, why }], protectedLibs: [], bridged: [] }
 */
export function napiProtect(root, P, files, { ts, json5, findFiles, SKIP, guardFile, policy, atomic }) {
  const res = { renamed: [], skipped: [], protectedLibs: [], bridged: [] }
  if (atomic) return res // 元服务不允许原生代码
  const dirs = []
  for (const cm of findFiles(root, (p) => /\/src\/main\/cpp\/CMakeLists\.txt$/.test(p) && !SKIP.test(relative(root, p)))) {
    const txt = readFileSync(cm, 'utf8')
    if (txt.includes('slb_napi.cpp')) continue
    const libs = [...txt.matchAll(/add_library\s*\(\s*([\w.-]+)\s+SHARED/gi)].map((m) => m[1])
    if (!libs.length) continue
    const cppDir = dirname(cm)
    const modDir = cppDir.slice(0, cppDir.indexOf('/src/main/cpp'))
    let deps = {}
    try {
      deps = json5(readFileSync(join(modDir, 'oh-package.json5'), 'utf8')).dependencies || {}
    } catch {}
    const L = libs.map((name) => {
      const so = `lib${name}.so`
      const dep = typeof deps[so] === 'string' && deps[so].startsWith('file:') ? join(modDir, deps[so].slice(5)) : null
      let dts = null
      if (dep && existsSync(dep)) {
        let types = 'index.d.ts'
        try {
          types = json5(readFileSync(join(dep, 'oh-package.json5'), 'utf8')).types || types
        } catch {}
        if (existsSync(join(dep, types))) dts = join(dep, types)
      }
      return { name, so, dts, exports: dts ? dtsExports(readFileSync(dts, 'utf8')) : new Set() }
    })
    const csrc = findFiles(cppDir, (p) => /\.(c|cc|cpp|cxx)$/.test(p) && !/(^|\/)(third[-_]?party|thirdparty|vendor|external|deps)(\/|$)/i.test(relative(cppDir, p)))
    dirs.push({ cm, txt, cppDir, modDir, libs: L, csrc })
  }
  if (!dirs.length) return res

  // 1. 接口名混淆
  const taken = new Set()
  const libInfo = new Map() // 'libx.so' → { dir, map: Map(旧 → 新) }
  if (P.napiRename !== false) {
    for (const d of dirs) {
      const all = new Set(d.libs.flatMap((l) => [...l.exports]))
      for (const n of all) taken.add(n)
      const found = new Set()
      d.regs = new Map()
      for (const p of d.csrc) {
        const hits = cRegistrations(readFileSync(p, 'utf8'), all)
        d.regs.set(p, hits)
        for (const h of hits) found.add(h.name)
      }
      d.map = new Map()
      for (const n of found) d.map.set(n, null)
      for (const l of d.libs) if (l.dts) libInfo.set(l.so, { dir: d, lib: l })
    }
    for (const d of dirs) for (const n of d.map.keys()) d.map.set(n, randName(taken))
    const renameOf = (so, name) => {
      const i = libInfo.get(so)
      return i && i.lib.exports.has(name) ? i.dir.map.get(name) || null : null
    }
    renameOf.has = (so) => libInfo.has(so)
    const perFile = new Map()
    const unsafe = new Set()
    for (const f of files) {
      if (!/\.(ets|ts)$/.test(f.path) || f.src === undefined) continue
      const u = arktsUses(ts, f, renameOf)
      for (const x of u.unsafe) unsafe.add(x)
      if (u.edits.length || u.used.size) perFile.set(f, u)
    }
    // 不安全的库：所在目录里它导出的名字都不改（同目录别的库若同名导出也一起保留）
    for (const so of unsafe) {
      const i = libInfo.get(so)
      res.skipped.push({ lib: so, why: '模块对象有无法追踪的用法（当值传递 / 下标访问 / 动态导入 / export *）' })
      for (const n of i.lib.exports) i.dir.map.delete(n)
    }
    for (const [f, u] of perFile) {
      const keep = u.edits.filter((e) => [...libInfo.values()].some((i) => [...i.dir.map.values()].includes(e.text.split(' as ')[0])))
      if (keep.length) f.src = applyEdits(f.src, keep)
    }
    for (const d of dirs) {
      if (!d.map.size) continue
      for (const [p, hits] of d.regs) {
        const h = hits.filter((x) => d.map.has(x.name))
        if (h.length) writeFileSync(p, applyEdits(readFileSync(p, 'utf8'), h.map((x) => ({ start: x.start, end: x.end, text: JSON.stringify(d.map.get(x.name)) }))))
      }
      for (const l of d.libs) {
        if (!l.dts) continue
        const names = [...l.exports].filter((n) => d.map.has(n))
        if (!names.length) continue
        let t = readFileSync(l.dts, 'utf8')
        t = t.replace(/^(\s*export\s+(?:declare\s+)?(?:const|let|var|function)\s+)([A-Za-z_$][\w$]*)/gm, (m, a, n) => (d.map.has(n) ? a + d.map.get(n) : m))
        writeFileSync(l.dts, t)
        res.renamed.push({ lib: l.so, names })
      }
    }
  }

  // 2 + 3. 原生侧检测 + 隐藏接口
  if (P.napiGuard === false) return res
  const inj = policy.harmony?.detections?.injection?.action ?? 'report'
  const guardMod = guardFile ? guardFile.path.slice(0, guardFile.path.indexOf('/src/main/ets/')) : null
  for (const d of dirs) {
    const hidden = randName(taken)
    const bridged = guardFile && d.modDir === guardMod ? d.libs.filter((l) => l.dts) : []
    writeFileSync(join(d.cppDir, 'slb_napi.cpp'), nativeCode({ hidden, exitOnHit: inj === 'exit' && !bridged.length, key: randomBytes(1)[0] }))
    let add = '\n# SLB-Shield：NAPI 调用层防护（桥接层 hook 检测 + 代码段完整性，隐藏接口交给 ArkTS 防护）\n'
    for (const l of d.libs) add += `target_sources(${l.name} PRIVATE slb_napi.cpp)\ntarget_link_options(${l.name} PRIVATE -Wl,--wrap=napi_module_register)\n`
    writeFileSync(d.cm, readFileSync(d.cm, 'utf8') + add)
    res.protectedLibs.push(...d.libs.map((l) => l.so))
    for (const l of d.libs) if (l.dts) writeFileSync(l.dts, readFileSync(l.dts, 'utf8').replace(/\s*$/, '\n') + `export const ${hidden}: () => string;\n`)
    if (!bridged.length) continue
    let g = guardFile.src
    const calls = []
    bridged.forEach((l, k) => {
      const bind = `slbNx${k}${randomBytes(2).toString('hex')}`
      g = g.replace(/^(\/\*[^]*?\*\/\n)/, `$1import ${bind} from '${l.so}';\n`)
      calls.push(`      const r${k}: string = ${bind}.${hidden}();\n      if (r${k}.length > 0) {\n        SlbGuard.hit(1, 'native:' + r${k});\n      }`)
      res.bridged.push(l.so)
    })
    const method = `  /** NAPI 调用层（原生侧检测结果）：napi 导入槽被改、napi 函数入口或本库代码段与磁盘不一致 */\n  private static nativeState(): void {\n    try {\n${calls.join('\n')}\n    } catch (e) {\n    }\n  }\n\n  static check(): void {\n    SlbGuard.tracer();\n    SlbGuard.nativeState();`
    if (!g.includes('  static check(): void {\n    SlbGuard.tracer();')) throw new Error('NAPI 防护接入失败：防护模板中找不到 check()')
    guardFile.src = g.replace('  static check(): void {\n    SlbGuard.tracer();', method)
  }
  return res
}
