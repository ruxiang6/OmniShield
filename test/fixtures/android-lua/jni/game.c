/* Lua 脚本游戏样本的原生部分：AAssetManager 读脚本（三种读法），Lua 5.4 执行 main.lua，返回结果字符串 */
#include <jni.h>
#include <stdlib.h>
#include <string.h>
#include <android/asset_manager.h>
#include <android/asset_manager_jni.h>
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"

static AAssetManager *g_am;

/* 读法 1：getBuffer 一次取全部 */
static char *read_buffer(const char *name, size_t *len) {
  AAsset *a = AAssetManager_open(g_am, name, AASSET_MODE_BUFFER);
  if (!a) return 0;
  size_t n = (size_t)AAsset_getLength(a);
  const void *p = AAsset_getBuffer(a);
  char *out = p ? malloc(n) : 0;
  if (out) memcpy(out, p, n);
  AAsset_close(a);
  *len = n;
  return out;
}
/* 读法 2：7 字节一块 AAsset_read（流式） */
static char *read_chunks(const char *name, size_t *len) {
  AAsset *a = AAssetManager_open(g_am, name, AASSET_MODE_STREAMING);
  if (!a) return 0;
  size_t cap = 256, n = 0;
  char *out = malloc(cap);
  for (;;) {
    if (n + 7 > cap) out = realloc(out, cap *= 2);
    int r = AAsset_read(a, out + n, 7);
    if (r <= 0) break;
    n += (size_t)r;
  }
  AAsset_close(a);
  *len = n;
  return out;
}
/* 读法 3：先 seek 到中间读一段（丢弃），再 seek 回开头读全部（随机访问） */
static char *read_seek(const char *name, size_t *len) {
  AAsset *a = AAssetManager_open(g_am, name, AASSET_MODE_RANDOM);
  if (!a) return 0;
  off_t n = AAsset_getLength(a);
  char tmp[64];
  AAsset_seek(a, n / 2, SEEK_SET);
  AAsset_read(a, tmp, sizeof(tmp));
  AAsset_seek(a, 0, SEEK_SET);
  char *out = malloc((size_t)n);
  size_t got = 0;
  while (got < (size_t)n) {
    int r = AAsset_read(a, out + got, (size_t)n - got);
    if (r <= 0) break;
    got += (size_t)r;
  }
  AAsset_close(a);
  *len = got;
  return out;
}
static int loader(lua_State *L) {
  const char *mod = luaL_checkstring(L, 1);
  char path[128];
  size_t len = 0;
  char *src = 0;
  if (!strcmp(mod, "util")) src = read_chunks("scripts/util.lua", &len);
  else if (!strcmp(mod, "data")) src = read_seek("scripts/data.lua", &len);
  else if (!strcmp(mod, "bc")) src = read_buffer("scripts/bc.luac", &len);
  else return 0;
  if (!src) return luaL_error(L, "asset %s missing", mod);
  snprintf(path, sizeof(path), "@%s", mod);
  int r = luaL_loadbufferx(L, src, len, path, 0);
  free(src);
  if (r != LUA_OK) return lua_error(L);
  lua_call(L, 0, 1);
  return 1;
}

JNIEXPORT jstring JNICALL Java_com_example_luagame_MainActivity_run(JNIEnv *env, jclass c, jobject am) {
  (void)c;
  g_am = AAssetManager_fromJava(env, am);
  lua_State *L = luaL_newstate();
  luaL_openlibs(L);
  /* require 先找 preload：把三个模块都指向 loader */
  lua_getglobal(L, "package");
  lua_getfield(L, -1, "preload");
  const char *mods[] = {"util", "data", "bc"};
  for (int i = 0; i < 3; i++) {
    lua_pushcfunction(L, loader);
    lua_setfield(L, -2, mods[i]);
  }
  lua_pop(L, 2);
  size_t len = 0;
  char *src = read_buffer("scripts/main.lua", &len);
  const char *res;
  char err[512];
  if (!src) res = "main missing";
  else if (luaL_loadbufferx(L, src, len, "@main", "t") != LUA_OK || lua_pcall(L, 0, 1, 0) != LUA_OK) {
    snprintf(err, sizeof(err), "LUAERR %s", lua_tostring(L, -1));
    res = err;
  } else res = lua_tostring(L, -1);
  jstring out = (*env)->NewStringUTF(env, res ? res : "nil");
  free(src);
  lua_close(L);
  return out;
}
