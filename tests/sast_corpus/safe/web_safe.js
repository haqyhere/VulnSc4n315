// Safe JS/TS corpus samples — MUST produce ZERO false positives
const cp = require("child_process");

// Comments mentioning innerHTML = x or eval(x) must be ignored
function safeSql(db, id) {
  return db.query("SELECT * FROM users WHERE id = $1", [id]);
}
function safeDom(el, text) {
  el.textContent = text;
}
function safeCmd(arg) {
  return cp.execFileSync("ls", [arg]);
}
function safeParse(raw) {
  return JSON.parse(raw);
}
const tlsOpts = { rejectUnauthorized: true };
