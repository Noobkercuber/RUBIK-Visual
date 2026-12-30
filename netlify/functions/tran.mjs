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
const newKey = () => Date.now() + "-" + randomBytes(4).toString("hex");
const str = (v, max) => typeof v === "string" && v.length <= max;

async function banOf(name) {
  const b = await db("ban").get(id(name), { type: "json" });
  if (b && b.until && b.until < Date.now()) { await db("ban").delete(id(name)); return null; }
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
  return user && user.tokens.includes(sha(d.token)) ? user : null;
}
async function rows(store, max) {
  const s = db(store);
  const { blobs } = await s.list();
  const keys = blobs.map((b) => b.key).sort().reverse().slice(0, max);
  const list = await Promise.all(keys.map(async (k) => ({ id: k, ...(await s.get(k, { type: "json" })) })));
  return { list, total: blobs.length };
}

async function admin(d) {
  const pass = process.env.ADMIN_PASS;
  if (!pass) return out({ error: "nopass" }, 500);
  if (!str(d.pass, 64) || !same(d.pass, pass)) { await slow(); return out({ error: "auth" }, 401); }
  if (d.do === "ban" || d.do === "unban") {
    if (!str(d.target, 16) || !NAME.test(d.target) || d.target.toLowerCase() === ADMIN) return out({ error: "data" }, 400);
    if (d.do === "unban") await db("ban").delete(id(d.target));
    else {
      const m = Number(d.minutes);
      if (!Number.isFinite(m) || m < 0 || m > 5256000) return out({ error: "data" }, 400);
      await db("ban").setJSON(id(d.target), { name: d.target, until: m ? Date.now() + m * 60000 : 0 });
    }
    return out({ ok: true });
  }
  if (d.do === "done") { if (str(d.id, 40)) await db("report").delete(d.id); return out({ ok: true }); }
  const matches = await rows("tran", 100);
  const reports = await rows("report", 100);
  const { blobs } = await db("acc").list();
  const bans = (await db("ban").list()).blobs;
  const users = new Map(blobs.map((b) => [b.key, { name: decodeURIComponent(b.key) }]));
  for (const b of bans) {
    const x = await banOf(decodeURIComponent(b.key));
    if (x) users.set(b.key, { name: x.name, until: x.until });
  }
  return out({ rows: matches.list, total: matches.total, reports: reports.list, users: [...users.values()] });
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
    } else if (d.act === "reg") {
      if (user) return out({ error: "exists" }, 409);
      const salt = randomBytes(16).toString("hex");
      user = { name: d.name, salt, hash: hashPw(d.pass, salt), data: {}, tokens: [] };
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
    return out({ ok: true });
  }
  if (d.act === "report") {
    if (!str(d.target, 16) || !str(d.kind, 40) || !str(d.text, 300)) return out({ error: "data" }, 400);
    await db("report").setJSON(newKey(), { at: Date.now(), from: user.name, target: d.target, kind: d.kind, text: d.text });
    return out({ ok: true });
  }
  if (d.act === "add") {
    const time = (v) => Number.isInteger(v) && v >= -1 && v < 36000000;
    if (!(str(d.code, 16) && str(d.b, 16) && time(d.ta) && time(d.tb) && Number.isInteger(d.n) && ["game", "timer"].includes(d.mode)))
      return out({ error: "data" }, 400);
    await db("tran").setJSON(newKey(), { at: Date.now(), code: d.code, n: d.n, mode: d.mode, a: user.name, b: d.b, ta: d.ta, tb: d.tb });
    return out({ ok: true });
  }
  return out({ error: "act" }, 400);
};

export const config = { path: "/api/tran" };
