import { getStore } from "@netlify/blobs";
import { scryptSync, randomBytes, createHash, timingSafeEqual } from "node:crypto";

const ADMIN = "noobker";
const NAME = /^[\p{L}\p{M}\p{N} _.-]{2,16}$/u;
const SYNC = /^wca-(best-|bt-|bare$|flat$|mode$|sub$|keys$|insp$)/;
const out = (data, status = 200) => Response.json(data, { status });
const db = (name) => getStore({ name, consistency: "strong" });
const id = (name) => encodeURIComponent(name.toLowerCase());
const sha = (s) => createHash("sha256").update(s).digest("hex");
const hashPw = (pw, salt) => scryptSync(pw, salt, 32).toString("hex");
const same = (a, b) => timingSafeEqual(Buffer.from(sha(a)), Buffer.from(sha(b)));
const slow = () => new Promise((r) => setTimeout(r, 800));
const MONTH = 30 * 86400000;
const newKey = () => Date.now() + "-" + randomBytes(4).toString("hex");
const str = (v, max) => typeof v === "string" && v.length <= max;

async function banOf(name) {
  const b = await db("ban").get(id(name), { type: "json" });
  if (b && b.until && b.until < Date.now()) { await db("ban").delete(id(name)); return null; }
  // bản ghi cấm vĩnh viễn kiểu cũ: xoá tài khoản rồi thả tên
  if (b && !b.until) { await db("acc").delete(id(name)); await db("ban").delete(id(name)); return null; }
  return b;
}
function merge(old, add) {
  const data = { ...(old || {}) };
  for (const [k, x] of Object.entries(add || {}).slice(0, 200)) {
    if (!SYNC.test(k) || k.length > 40 || !Array.isArray(x) || !str(x[0], 4000) || !Number.isFinite(x[1])) continue;
    const t = Math.min(x[1], Date.now() + 60000);
    if (!data[k] || t > data[k][1]) data[k] = [x[0], t];
  }
  return data;
}
function session(user) {
  const token = randomBytes(24).toString("hex");
  user.tokens = [...(user.tokens || []), sha(token)].slice(-8);
  return token;
}
async function who(d) {
  if (!str(d.name, 16) || !str(d.token, 64)) return null;
  const user = await db("acc").get(id(d.name), { type: "json" });
  if (!user || !user.tokens.includes(sha(d.token))) return null;
  // đổi ADMIN_PASS thì mọi máy đang nhớ admin phải đăng nhập lại
  if (d.name.toLowerCase() === ADMIN && user.apw !== sha(process.env.ADMIN_PASS || "")) return null;
  return user;
}
async function rows(store, max) {
  const s = db(store);
  const { blobs } = await s.list();
  const keys = blobs.map((b) => b.key).sort().reverse().slice(0, max);
  const list = await Promise.all(keys.map(async (k) => ({ id: k, ...(await s.get(k, { type: "json" })) })));
  return { list, total: blobs.length };
}

// khoá ván đấu: thờiGian~mãVán~mình~đốiThủ ("~" không có trong tên)
async function matchKeys() {
  const s = db("tran");
  const { blobs } = await s.list();
  const keep = [], limit = Date.now() - MONTH;
  for (const b of blobs) {
    if (parseInt(b.key, 10) < limit) await s.delete(b.key);
    else keep.push(b.key);
  }
  return keep.sort().reverse();
}
// gộp hai bản ghi (mỗi người một bản) thành một ván
async function matches(keys, max) {
  const s = db("tran"), groups = new Map();
  for (const k of keys) {
    const g = k.split("~")[1] || k;
    if (!groups.has(g)) { if (groups.size >= max) continue; groups.set(g, []); }
    groups.get(g).push(k);
  }
  return Promise.all([...groups.values()].map(async (ks) => {
    const [x, y] = await Promise.all(ks.map((k) => s.get(k, { type: "json" })));
    if (x.a) return x; // bản ghi kiểu cũ
    return { mid: x.mid, at: x.at, code: x.code, n: x.n, mode: x.mode, a: x.me, b: y ? y.me : x.opp, ta: x.ms, tb: y ? y.ms : null };
  }));
}

async function admin(d) {
  const pass = process.env.ADMIN_PASS;
  if (!pass) return out({ error: "nopass" }, 500);
  if (d.pass) {
    if (!str(d.pass, 64) || !same(d.pass, pass)) { await slow(); return out({ error: "auth" }, 401); }
  } else if (String(d.name).toLowerCase() !== ADMIN || !(await who(d))) return out({ error: "auth" }, 401);
  if (d.do === "ban" || d.do === "unban") {
    if (!str(d.target, 16) || !NAME.test(d.target) || d.target.toLowerCase() === ADMIN) return out({ error: "data" }, 400);
    if (d.do === "unban") await db("ban").delete(id(d.target));
    else {
      const m = Number(d.minutes);
      if (!Number.isFinite(m) || m < 0 || m > 5256000) return out({ error: "data" }, 400);
      // vĩnh viễn = xoá tài khoản, tên được thả ra cho người đăng ký trước
      if (!m) { await db("acc").delete(id(d.target)); await db("queue").delete(id(d.target)); await db("ban").delete(id(d.target)); }
      else await db("ban").setJSON(id(d.target), { name: d.target, until: Date.now() + m * 60000 });
    }
    return out({ ok: true });
  }
  if (d.do === "done") { if (str(d.id, 40)) await db("report").delete(d.id); return out({ ok: true }); }
  if (d.do === "replay") {
    const keys = (await matchKeys()).filter((k) => str(d.mid, 16) && k.split("~")[1] === d.mid);
    const sides = await Promise.all(keys.map((k) => db("tran").get(k, { type: "json" })));
    return out({ sides });
  }
  const keys = await matchKeys();
  const list = await matches(keys, 100);
  const reports = await rows("report", 100);
  const { blobs } = await db("acc").list();
  const bans = (await db("ban").list()).blobs;
  const users = new Map(blobs.map((b) => [b.key, { name: decodeURIComponent(b.key) }]));
  for (const b of bans) {
    const x = await banOf(decodeURIComponent(b.key));
    if (x) users.set(b.key, { name: x.name, until: x.until });
  }
  return out({ rows: list, total: list.length, reports: reports.list, users: [...users.values()] });
}

export default async (req) => {
  if (req.method !== "POST") return out({ error: "method" }, 405);
  let d;
  try {
    const body = await req.text();
    if (body.length > 150000) return out({ error: "big" }, 413);
    d = JSON.parse(body);
  } catch { return out({ error: "json" }, 400); }
  if (!d || typeof d !== "object") return out({ error: "json" }, 400);
  if (d.act === "admin") return admin(d);

  if (!str(d.name, 16) || !NAME.test(d.name)) return out({ error: "name" }, 400);
  const low = d.name.toLowerCase(), accs = db("acc");
  const ban = await banOf(d.name);
  if (ban && low !== ADMIN && d.act !== "delete") return out({ error: "ban", until: ban.until }, 403);

  if (d.act === "reg" || d.act === "login") {
    if (!str(d.pass, 64) || d.pass.length < 4) return out({ error: "pass" }, 400);
    let user = await accs.get(id(d.name), { type: "json" });
    if (low === ADMIN) {
      const pass = process.env.ADMIN_PASS;
      if (d.act === "reg") return out({ error: "reserved" }, 403);
      if (!pass) return out({ error: "nopass" }, 500);
      if (!same(d.pass, pass)) { await slow(); return out({ error: "auth" }, 401); }
      user ||= { name: "Noobker", data: {}, tokens: [] };
      if (user.apw !== sha(pass)) { user.apw = sha(pass); user.tokens = []; }
    } else if (d.act === "reg") {
      if (user) return out({ error: "exists" }, 409);
      const salt = randomBytes(16).toString("hex");
      user = { name: d.name, salt, hash: hashPw(d.pass, salt), data: {}, tokens: [], created: Date.now() };
    } else {
      if (!user) return out({ error: "noacc" }, 404);
      if (!same(hashPw(d.pass, user.salt), user.hash)) { await slow(); return out({ error: "auth" }, 401); }
    }
    const token = session(user);
    const res = await accs.setJSON(id(d.name), user, d.act === "reg" ? { onlyIfNew: true } : {});
    if (res && res.modified === false) return out({ error: "exists" }, 409);
    return out({ token, name: user.name, data: user.data, admin: low === ADMIN });
  }

  const user = await who(d);
  if (!user) return out({ error: "session" }, 401);

  if (d.act === "resume") return out({ name: user.name, data: user.data, admin: low === ADMIN });
  if (d.act === "logout") {
    await accs.setJSON(id(d.name), { ...user, tokens: user.tokens.filter((t) => t !== sha(d.token)) });
    return out({ ok: true });
  }
  if (d.act === "sync") {
    const data = merge(user.data, d.data);
    if (JSON.stringify(data) !== JSON.stringify(user.data)) await accs.setJSON(id(d.name), { ...user, data });
    return out({ data });
  }
  if (d.act === "find") {
    const q = db("queue"), mine = id(d.name), now = Date.now();
    if (d.cancel) { await q.delete(mine); return out({ ok: true }); }
    if (!str(d.code, 6) || !/^[A-Z0-9]{6}$/.test(d.code) || !["game", "timer"].includes(d.mode)) return out({ error: "data" }, 400);
    const me = await q.get(mine, { type: "json" });
    const since = me && now - me.seen < 12000 && me.mode === d.mode ? me.since : now;
    const { blobs } = await q.list();
    let best = null;
    for (const b of blobs.slice(0, 200)) {
      if (b.key === mine) continue;
      const o = await q.get(b.key, { type: "json" });
      if (!o || now - o.seen > 12000) { await q.delete(b.key); continue; }
      // chỉ người đến sau mới vào phòng người đến trước, để hai bên không vào chéo nhau
      const earlier = o.since < since || (o.since === since && b.key < mine);
      if (o.mode === d.mode && earlier && (!best || o.since < best.since)) best = { ...o, key: b.key };
    }
    if (best) { await q.delete(best.key); await q.delete(mine); return out({ join: best.code }); }
    await q.setJSON(mine, { code: d.code, mode: d.mode, since, seen: now });
    return out({ wait: true });
  }
  if (d.act === "delete") {
    if (low === ADMIN || !str(d.pass, 64)) return out({ error: "data" }, 400);
    if (!same(hashPw(d.pass, user.salt), user.hash)) { await slow(); return out({ error: "auth" }, 401); }
    await accs.delete(id(d.name));
    await db("queue").delete(id(d.name));
    return out({ ok: true });
  }
  if (d.act === "report") {
    if (!str(d.target, 16) || !str(d.kind, 40) || !str(d.text, 300)) return out({ error: "data" }, 400);
    await db("report").setJSON(newKey(), { at: Date.now(), from: user.name, target: d.target, kind: d.kind, text: d.text, mid: /^[0-9a-f]{16}$/.test(d.mid) ? d.mid : "" });
    return out({ ok: true });
  }
  if (d.act === "history") {
    const me = id(d.name);
    const keys = await matchKeys();
    const mine = new Set(keys.filter((k) => k.split("~")[2] === me && parseInt(k, 10) >= (user.created || 0)).map((k) => k.split("~")[1]));
    return out({ rows: await matches(keys.filter((k) => mine.has(k.split("~")[1])), 50) });
  }
  if (d.act === "add") {
    const time = (v) => Number.isInteger(v) && v >= -1 && v < 36000000;
    const okMove = (e) => Array.isArray(e) && e.length === 8 && e.every(Number.isFinite);
    if (!(/^[0-9a-f]{16}$/.test(d.mid) && str(d.code, 16) && str(d.b, 16) && time(d.ms) && Number.isInteger(d.n) && ["game", "timer"].includes(d.mode)
      && Array.isArray(d.scr) && d.scr.length <= 30 && d.scr.every((m) => /^[RLUDFB]['2]?$/.test(m))
      && Array.isArray(d.log) && d.log.length <= 900 && d.log.every(okMove)))
      return out({ error: "data" }, 400);
    const keys = await matchKeys(), mine = id(user.name);
    const same = keys.map((k) => k.split("~")).filter((p) => p[1] === d.mid);
    // mỗi người chỉ gửi một lần cho một ván, mỗi ván tối đa hai người
    if (same.some((p) => p[2] === mine) || same.length >= 2) return out({ ok: true });
    await db("tran").setJSON(`${Date.now()}~${d.mid}~${mine}~${id(d.b)}`,
      { mid: d.mid, at: Date.now(), code: d.code, n: d.n, mode: d.mode, me: user.name, opp: d.b, ms: d.ms, scr: d.scr, log: d.log });
    return out({ ok: true });
  }
  return out({ error: "act" }, 400);
};

export const config = { path: "/api/tran" };
