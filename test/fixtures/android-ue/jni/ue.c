/* 仿 Unreal Engine 安卓文件层的读法（FAndroidPlatformFile / FZipUnionFile）：
 *   A. AAssetManager_open("main.obb.png") + AAsset_openFileDescriptor64 拿到 APK 的 fd 与条目起点，pread64 解析内层 zip（APK 内 OBB）、读 PAK / .utoc
 *   B. open(APK 路径) + pread 解析外层 APK 的 zip 目录，找到 assets/main.obb.png，再按偏移读内层 PAK
 *   C. 散放的 assets/UEGame/Content/Paks/pakchunk1-Android.pak：lseek + read 分块读
 *   D. 同一个散放 PAK：mmap 映射后读
 *   E / F / G. 外部 OBB（getObbDir()/main.1.<包名>.obb，存在时）：open + pread、fopen + fread 解析 zip 读 PAK；mmap 整个文件读 PAK
 * 每个文件算 FNV-1a 64 并查 PAK 尾部魔数 0x5A6F12E1，返回结果字符串（原版与加固版应完全一致） */
#include <jni.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <android/asset_manager.h>
#include <android/asset_manager_jni.h>

typedef struct { int fd; int64_t base; int mode; FILE *fp; } src_t; /* mode 0 = pread64，1 = pread，2 = lseek + read，3 = fseeko + fread */

static long rd(src_t *s, int64_t off, void *buf, size_t n) {
  if (s->mode == 0) return (long)pread64(s->fd, buf, n, (off64_t)(s->base + off));
  if (s->mode == 1) return (long)pread(s->fd, buf, n, (off_t)(s->base + off));
  if (s->mode == 3) {
    if (fseeko(s->fp, (off_t)(s->base + off), SEEK_SET)) return -1;
    return (long)fread(buf, 1, n, s->fp);
  }
  if (lseek(s->fd, (off_t)(s->base + off), SEEK_SET) < 0) return -1;
  size_t got = 0;
  while (got < n) {
    long r = (long)read(s->fd, (char *)buf + got, n - got > 777 ? 777 : n - got); /* 小块读：跨块边界 */
    if (r <= 0) break;
    got += (size_t)r;
  }
  return (long)got;
}
static uint16_t u16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t u32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* 文件 [off, off+len) 的 FNV-1a 64 与尾部 256 字节里有没有 PAK 魔数 */
static void digest(src_t *s, int64_t off, int64_t len, char *out, size_t cap, const char *tag, const char *name) {
  uint64_t h = 14695981039346656037ULL;
  uint8_t buf[4096];
  int64_t p = 0;
  int magic = 0;
  while (p < len) {
    size_t take = len - p < (int64_t)sizeof(buf) ? (size_t)(len - p) : sizeof(buf);
    long r = rd(s, off + p, buf, take);
    if (r <= 0) break;
    for (long i = 0; i < r; i++) {
      h = (h ^ buf[i]) * 1099511628211ULL;
      if (p + i + 4 <= len && p + i >= len - 256 && i + 4 <= r && u32(buf + i) == 0x5A6F12E1u) magic = 1;
    }
    p += r;
  }
  size_t L = strlen(out);
  snprintf(out + L, cap - L, "%s:%s=%016llx%s;", tag, name, (unsigned long long)h, magic ? "+M" : "");
}

/* 在 [0, total) 这份 zip 里找条目：返回数据起点 / 长度（要求不压缩）；name 为 NULL 时对所有 .pak / .utoc / .ucas 调 digest */
static int zip_walk(src_t *s, int64_t total, const char *want, int64_t *doff, int64_t *dlen, char *out, size_t cap, const char *tag) {
  uint8_t tail[66000];
  int64_t tl = total < (int64_t)sizeof(tail) ? total : (int64_t)sizeof(tail);
  if (rd(s, total - tl, tail, (size_t)tl) != tl) return -1;
  int64_t e = -1;
  for (int64_t i = tl - 22; i >= 0; i--) if (u32(tail + i) == 0x06054b50) { e = i; break; }
  if (e < 0) return -2;
  uint32_t n = u16(tail + e + 10), cdoff = u32(tail + e + 16), cdlen = u32(tail + e + 12);
  uint8_t *cd = malloc(cdlen);
  if (!cd || rd(s, cdoff, cd, cdlen) != (long)cdlen) { free(cd); return -3; }
  int found = -4;
  uint32_t p = 0;
  for (uint32_t i = 0; i < n && p + 46 <= cdlen; i++) {
    uint16_t method = u16(cd + p + 10), nl = u16(cd + p + 28), el = u16(cd + p + 30), cl = u16(cd + p + 32);
    uint32_t csize = u32(cd + p + 20), lho = u32(cd + p + 42);
    char name[512];
    size_t k = nl < sizeof(name) - 1 ? nl : sizeof(name) - 1;
    memcpy(name, cd + p + 46, k);
    name[k] = 0;
    uint8_t lh[30];
    int64_t data = -1;
    if (rd(s, lho, lh, 30) == 30 && u32(lh) == 0x04034b50) data = (int64_t)lho + 30 + u16(lh + 26) + u16(lh + 28);
    if (want && !strcmp(name, want) && data >= 0 && method == 0) { *doff = data; *dlen = csize; found = 0; }
    if (!want && data >= 0 && method == 0) {
      size_t L = strlen(name);
      if ((L > 4 && !strcmp(name + L - 4, ".pak")) || (L > 5 && (!strcmp(name + L - 5, ".utoc") || !strcmp(name + L - 5, ".ucas")))) {
        const char *b = strrchr(name, '/');
        digest(s, data, csize, out, cap, tag, b ? b + 1 : name);
        found = 0;
      }
    }
    p += 46u + nl + el + cl;
  }
  free(cd);
  return found;
}

JNIEXPORT jstring JNICALL Java_com_epicgames_ue4_GameActivity_run(JNIEnv *env, jclass cls, jobject jam, jstring japk, jstring jobb) {
  (void)cls;
  static char out[4096];
  out[0] = 0;
  AAssetManager *am = AAssetManager_fromJava(env, jam);
  const char *apk = (*env)->GetStringUTFChars(env, japk, 0);
  /* A：AAsset_openFileDescriptor64 + pread64 */
  AAsset *a = AAssetManager_open(am, "main.obb.png", AASSET_MODE_UNKNOWN);
  if (a) {
    off64_t st = 0, len = 0;
    int fd = AAsset_openFileDescriptor64(a, &st, &len);
    AAsset_close(a);
    if (fd >= 0) {
      src_t s = {fd, st, 0, 0};
      int r = zip_walk(&s, len, 0, 0, 0, out, sizeof(out), "A");
      if (r) { size_t L = strlen(out); snprintf(out + L, sizeof(out) - L, "A:zip%d;", r); }
      close(fd);
    } else strcat(out, "A:nofd;");
  } else strcat(out, "A:noasset;");
  /* B / C / D：自己打开 APK */
  int fd = open(apk, O_RDONLY);
  if (fd >= 0) {
    off_t total = lseek(fd, 0, SEEK_END);
    src_t s = {fd, 0, 1, 0};
    int64_t o = 0, l = 0;
    if (!zip_walk(&s, total, "assets/main.obb.png", &o, &l, 0, 0, 0)) {
      src_t in = {fd, o, 1, 0};
      int r = zip_walk(&in, l, 0, 0, 0, out, sizeof(out), "B");
      if (r) { size_t L = strlen(out); snprintf(out + L, sizeof(out) - L, "B:zip%d;", r); }
    } else strcat(out, "B:noobb;");
    if (!zip_walk(&s, total, "assets/UEGame/Content/Paks/pakchunk1-Android.pak", &o, &l, 0, 0, 0)) {
      src_t c = {fd, 0, 2, 0};
      digest(&c, o, l, out, sizeof(out), "C", "pakchunk1");
      /* D：按页对齐映射 */
      long pg = sysconf(_SC_PAGESIZE);
      off_t ao = (off_t)(o / pg * pg);
      size_t ml = (size_t)(o - ao + l);
      uint8_t *m = mmap(0, ml, PROT_READ, MAP_PRIVATE, fd, ao);
      if (m != MAP_FAILED) {
        uint64_t h = 14695981039346656037ULL;
        for (int64_t i = 0; i < l; i++) h = (h ^ m[o - ao + i]) * 1099511628211ULL;
        munmap(m, ml);
        size_t L = strlen(out);
        snprintf(out + L, sizeof(out) - L, "D:pakchunk1=%016llx;", (unsigned long long)h);
      } else strcat(out, "D:mmapfail;");
    } else strcat(out, "C:nopak;");
    close(fd);
  } else strcat(out, "B:noapk;");
  /* E / F / G：外部 OBB */
  const char *obb = jobb ? (*env)->GetStringUTFChars(env, jobb, 0) : 0;
  int ofd = obb ? open(obb, O_RDONLY) : -1;
  if (ofd >= 0) {
    off_t total = lseek(ofd, 0, SEEK_END);
    src_t e = {ofd, 0, 1, 0};
    int r = zip_walk(&e, total, 0, 0, 0, out, sizeof(out), "E");
    if (r) { size_t L = strlen(out); snprintf(out + L, sizeof(out) - L, "E:zip%d;", r); }
    int64_t o = 0, l = 0;
    int have = !zip_walk(&e, total, "UEGame/Content/Paks/UEGame-Android_ASTC.pak", &o, &l, 0, 0, 0);
    uint8_t *m = mmap(0, (size_t)total, PROT_READ, MAP_PRIVATE, ofd, 0);
    if (m != MAP_FAILED && have) {
      uint64_t h = 14695981039346656037ULL;
      for (int64_t i = 0; i < l; i++) h = (h ^ m[o + i]) * 1099511628211ULL;
      size_t L = strlen(out);
      snprintf(out + L, sizeof(out) - L, "G:UEGame-Android_ASTC.pak=%016llx;", (unsigned long long)h);
    } else strcat(out, "G:fail;");
    if (m != MAP_FAILED) munmap(m, (size_t)total);
    close(ofd);
    FILE *fp = fopen(obb, "rb");
    if (fp) {
      src_t f = {-1, 0, 3, fp};
      int r2 = zip_walk(&f, total, 0, 0, 0, out, sizeof(out), "F");
      if (r2) { size_t L = strlen(out); snprintf(out + L, sizeof(out) - L, "F:zip%d;", r2); }
      fclose(fp);
    }
  }
  if (obb) (*env)->ReleaseStringUTFChars(env, jobb, obb);
  (*env)->ReleaseStringUTFChars(env, japk, apk);
  return (*env)->NewStringUTF(env, out);
}
