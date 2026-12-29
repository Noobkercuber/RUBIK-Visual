import { getStore } from "@netlify/blobs";

export default async (req) => {
  const out = (data, status = 200) => Response.json(data, { status });
  if (req.method !== "POST") return out({ error: "method" }, 405);
  let d;
  try { d = JSON.parse((await req.text()).slice(0, 2000)); } catch { return out({ error: "json" }, 400); }
  const store = getStore({ name: "tran", consistency: "strong" });
  const text = (v) => typeof v === "string" && v.length > 0 && v.length <= 16;
  const time = (v) => Number.isInteger(v) && v >= -1 && v < 36000000;

  if (d?.act === "add") {
    if (!(text(d.code) && text(d.a) && text(d.b) && time(d.ta) && time(d.tb) && Number.isInteger(d.n) && ["game", "timer"].includes(d.mode)))
      return out({ error: "data" }, 400);
    const at = Date.now();
    await store.setJSON(at + "-" + Math.random().toString(36).slice(2, 8),
      { at, code: d.code, n: d.n, mode: d.mode, a: d.a, b: d.b, ta: d.ta, tb: d.tb });
    return out({ ok: true });
  }

  if (d?.act === "list") {
    const pass = process.env.ADMIN_PASS;
    if (!pass) return out({ error: "nopass" }, 500);
    if (d.pass !== pass) {
      await new Promise((r) => setTimeout(r, 1000));
      return out({ error: "auth" }, 401);
    }
    const { blobs } = await store.list();
    const keys = blobs.map((b) => b.key).sort().reverse().slice(0, 100);
    const rows = await Promise.all(keys.map((k) => store.get(k, { type: "json" })));
    return out({ rows: rows.filter(Boolean), total: blobs.length });
  }
  return out({ error: "act" }, 400);
};

export const config = { path: "/api/tran" };
