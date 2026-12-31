// Vulnerable JS/TS corpus samples (STATIC ONLY)
const cp = require("child_process");

function badSql(db, id) {
  return db.query(`SELECT * FROM users WHERE id = ${id}`);
}
function badDom(el, html) {
  el.innerHTML = html;
}
function badCmd(arg) {
  return cp.execSync("ls " + arg);
}
function badEval(expr) {
  return eval(expr);
}
const tlsOpts = { rejectUnauthorized: false };
