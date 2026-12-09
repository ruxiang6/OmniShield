import { SlbGm, SlbSm2KeyPair } from '../slbkit/SlbGm';
import { WhiteBoxSM4 } from '../slbkit/WhiteBoxSM4';
import common from '@ohos.app.ability.common';
import util from '@ohos.util';

function hex(u: Uint8Array): string {
  let s = '';
  for (let i = 0; i < u.length; i++) {
    s += (u[i] < 16 ? '0' : '') + u[i].toString(16);
  }
  return s;
}

function unhex(s: string): Uint8Array {
  const u = new Uint8Array(s.length / 2);
  for (let i = 0; i < u.length; i++) {
    u[i] = parseInt(s.substring(i * 2, i * 2 + 2), 16);
  }
  return u;
}

@Entry
@Component
struct GmTest {
  @State out: string = 'GM RUNNING';

  async aboutToAppear(): Promise<void> {
    const r: string[] = [];
    try {
      const enc = new util.TextEncoder();
      const msg = enc.encodeInto('SLB-Shield 国密自检');
      r.push('sm3=' + hex(await SlbGm.sm3(msg)));
      r.push('hmac=' + hex(await SlbGm.hmacSm3(unhex('000102030405060708090a0b0c0d0e0f'), msg)));
      const key = unhex('0123456789abcdeffedcba9876543210');
      const iv = unhex('00112233445566778899aabbccddeeff');
      const cbc = await SlbGm.sm4CbcEncrypt(key, iv, msg);
      r.push('cbc=' + hex(cbc));
      r.push('cbcdec=' + (hex(await SlbGm.sm4CbcDecrypt(key, iv, cbc)) === hex(msg)));
      const gcm = await SlbGm.sm4GcmEncrypt(key, iv.subarray(0, 12), msg, enc.encodeInto('aad'));
      r.push('gcm=' + hex(gcm));
      r.push('gcmdec=' + (hex(await SlbGm.sm4GcmDecrypt(key, iv.subarray(0, 12), gcm, enc.encodeInto('aad'))) === hex(msg)));
      const kp: SlbSm2KeyPair = await SlbGm.sm2Generate();
      const sig = await SlbGm.sm2Sign(kp.privateKey, msg);
      r.push('sm2pub=' + hex(kp.publicKey));
      r.push('sm2sig=' + hex(sig));
      r.push('sm2verify=' + (await SlbGm.sm2Verify(kp.publicKey, msg, sig)));
      const ct = await SlbGm.sm2Encrypt(kp.publicKey, msg);
      r.push('sm2dec=' + (hex(await SlbGm.sm2Decrypt(kp.privateKey, ct)) === hex(msg)));
      const ctx = getContext(this) as common.UIAbilityContext;
      const wb = new WhiteBoxSM4(ctx.resourceManager.getRawFileContentSync('wb-sm4.bin'));
      r.push('wbsm4=' + hex(wb.ctr(unhex('0102030405060708090a0b0c'), msg)));
    } catch (e) {
      r.push('ERR ' + JSON.stringify(e));
    }
    this.out = 'GM ' + r.join(' ');
  }

  build() {
    Column() {
      Text(this.out).id('gmOut').fontSize(6)
    }
  }
}
