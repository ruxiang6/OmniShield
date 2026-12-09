const util = require('../../utils/util.js')
const dayjs = require('../../miniprogram_npm/dayjs/index.js')
Page({
  data: { title: '账户首页', phone: '' },
  onLoad(q) { this.setData({ phone: util.maskPhone(q.phone || '13812345678'), day: dayjs() }) },
  onTapPay(e) { const p = { amount: e.amount, to: e.to, ts: 1700000000 }; return { sign: util.sign(p), msg: '支付确认：' + p.amount + ' 元' } },
  calcInterest(principal, days) { let r = 0; for (let i = 0; i < days; i++) r += principal * 0.0001; return Math.round(r * 100) / 100 }
})
