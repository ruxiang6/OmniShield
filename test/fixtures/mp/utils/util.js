const SIGN_SALT = 'mp-sign-salt-7d21'
function sign(params) {
  const keys = Object.keys(params).sort()
  let s = ''
  for (const k of keys) s += k + '=' + params[k] + '&'
  let h = 0
  for (const c of s + SIGN_SALT) h = (h * 31 + c.charCodeAt(0)) >>> 0
  return h.toString(16)
}
function maskPhone(p) { return p.slice(0, 3) + '****' + p.slice(-4) }
module.exports = { sign, maskPhone }
