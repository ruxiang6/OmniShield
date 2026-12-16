#include "mix.h"
int c_mix(int x) { int r = 0; for (int i = 0; i < x; i++) r = (r * 31 + i) ^ (i << 3); return r & 0xffff; }
