/* SLB-Shield 密钥白盒（AES-128 查表实现，C 版：iOS / 安卓 NDK / 鸿蒙 NAPI 通用）。表里没有密钥；只能加密 */
#ifndef SLB_WHITEBOX_H
#define SLB_WHITEBOX_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define SLB_WB_SIZE 372740
/* 校验表（大小 + 魔数），0 = 可用 */
int slb_wb_check(const uint8_t *tables, size_t len);
void slb_wb_encrypt_block(const uint8_t *tables, const uint8_t in[16], uint8_t out[16]);
/* CTR：计数器块 = nonce(12) ‖ 块号(4，大端)；in 与 out 可相同 */
void slb_wb_ctr(const uint8_t *tables, const uint8_t nonce[12], const uint8_t *in, uint8_t *out, size_t len);
#ifdef __cplusplus
}
#endif
#endif
