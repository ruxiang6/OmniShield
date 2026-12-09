import { syncCases, asyncCases } from '../selftest/Cases';
import preferences from '@ohos.data.preferences';
import relationalStore from '@ohos.data.relationalStore';
import common from '@ohos.app.ability.common';
import { BankKit, PayChannel } from 'bankkit';
import native from 'libentry.so';
import fs from '@ohos.file.fs';

@Component
struct ResultLine {
  @Prop text: string = '';
  @Prop idx: number = 0;

  build() {
    Text(`${this.idx}. ${this.text}`).fontSize(9)
  }
}

@Entry
@Component
struct SelfTest {
  @State lines: string[] = [];
  @State summary: string = 'RUNNING';
  @State tick: number = 0;

  @Builder
  header(title: string) {
    Row() {
      Text(title).fontSize(12).fontWeight(FontWeight.Bold)
      Text(`#${this.tick}`).fontSize(10)
    }
  }

  async aboutToAppear(): Promise<void> {
    const out: string[] = syncCases();
    const more: string[] = await asyncCases();
    more.forEach((x: string) => out.push(x));
    out.push('har=' + new BankKit('M1').sign('ORD-7', 9999) + new BankKit('M1').endpoint(PayChannel.CARD));
    out.push('native=' + native.probe());
    const ctx = getContext(this) as common.UIAbilityContext;
    try {
      const p = await preferences.getPreferences(ctx, 'selftest_prefs');
      const runs = (await p.get('runs', 0)) as number;
      await p.put('runs', runs + 1);
      await p.put('token', 'PREF-SECRET-TOKEN-42');
      await p.flush();
      out.push('prefs=' + ((await p.get('token', '')) as string) + ':' + (runs >= 0));
    } catch (e) {
      out.push('prefs=ERR ' + JSON.stringify(e));
    }
    try {
      const cfg: relationalStore.StoreConfig = { name: 'selftest.db', securityLevel: relationalStore.SecurityLevel.S1 };
      const store = await relationalStore.getRdbStore(ctx, cfg);
      await store.executeSql('CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)');
      await store.executeSql('INSERT INTO t (v) VALUES (?)', ['RDB-SECRET-ROW']);
      const rs = await store.querySql('SELECT COUNT(*) AS c, MAX(v) AS v FROM t');
      rs.goToFirstRow();
      out.push('rdb=' + rs.getString(rs.getColumnIndex('v')) + ':' + (rs.getLong(rs.getColumnIndex('c')) > 0));
      rs.close();
    } catch (e) {
      out.push('rdb=ERR ' + JSON.stringify(e));
    }
    // 落盘检查：数据库文件头是否为 SQLite 明文格式、是否能直接看到记录（加固版应为 enc，原版为 plain）
    try {
      const f = fs.openSync(ctx.databaseDir + '/rdb/selftest.db', fs.OpenMode.READ_ONLY);
      const buf = new ArrayBuffer(65536);
      const n = fs.readSync(f.fd, buf);
      fs.closeSync(f);
      const u = new Uint8Array(buf, 0, n);
      let head = '';
      for (let i = 0; i < 15; i++) {
        head += String.fromCharCode(u[i]);
      }
      let raw = '';
      for (let i = 0; i < n; i++) {
        raw += String.fromCharCode(u[i]);
      }
      out.push('diskcheck=' + (head === 'SQLite format 3' || raw.indexOf('RDB-SECRET-ROW') >= 0 ? 'plain' : 'enc'));
    } catch (e) {
      out.push('diskcheck=ERR ' + JSON.stringify(e));
    }
    this.lines = out;
    this.tick = out.length;
    this.summary = 'SELFTEST ' + out.join(' ; ');
  }

  build() {
    Column() {
      this.header('SLB-Shield 自检')
      Text(this.summary).fontSize(8).id('selftestSummary')
      ForEach(this.lines, (l: string, i: number) => {
        ResultLine({ text: l, idx: i })
      }, (l: string, i: number) => `${i}`)
    }.padding(8)
  }
}
