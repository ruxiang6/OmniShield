// 问题样本：明文 HTTP 地址与口令、危险函数、导出大量可读业务函数名、不剥离
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
const char *SERVER = "http://api.bank-demo.example/v1/login";
const char *CFG = "password=Bank@2026!xyz";
#define F(n) int n(const char *a, char *o) { strcpy(o, a); strcat(o, CFG); sprintf(o + 64, "%s", SERVER); return system(o) + (int)strlen(o); }
F(checkUserPassword) F(encryptCardNumber) F(verifyTradeSign) F(loadRiskConfig) F(getDeviceFingerprint) F(computeSessionKey) F(decryptServerReply)
F(buildLoginPacket) F(parseAccountInfo) F(signTransferOrder) F(validateOtpCode) F(storeUserToken) F(readLocalCache) F(uploadCrashLog)
F(fetchPublicKey) F(checkRootStatus) F(detectHookFrame) F(reportRiskEvent) F(refreshAccessToken) F(queryBalanceInfo) F(lockUserAccount) F(resetLoginState)
