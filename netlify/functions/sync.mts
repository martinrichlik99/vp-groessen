import { getStore } from "@netlify/blobs";
import type { Config } from "@netlify/functions";

const sha = async (s: string) =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))]
    .map((b) => b.toString(16).padStart(2, "0")).join("");

export default async (req: Request) => {
  const token = req.headers.get("x-auth") ?? "";
  if (!/^[0-9a-f]{64}$/.test(token)) return new Response("auth", { status: 401 });
  const store = getStore({ name: "vp-sync", consistency: "strong" });
  const hash = await sha(token);
  const stored = await store.get("auth");
  if (stored !== null && stored !== hash) return new Response("auth", { status: 403 });
  if (req.method === "GET") {
    const e = await store.get("daten", { type: "json" });
    return e === null || stored === null ? new Response("leer", { status: 404 }) : Response.json(e);
  }
  if (req.method !== "PUT") return new Response("method", { status: 405 });
  if (stored === null) {
    const r = await store.set("auth", hash, { onlyIfNew: true });
    if (r?.modified === false &&(await store.get("auth")) !== hash) return new Response("auth", { status: 403 });
  }
  const { base, daten } = await req.json();
  if (typeof daten !== "string" || daten.length > 4_000_000) return new Response("daten", { status: 400 });
  const cur = await store.getWithMetadata("daten", { type: "json" });
  const rev: number = cur ? (cur.data as { rev: number }).rev : 0;
  if (base !== rev) return Response.json(cur!.data, { status: 409 });
  const res = await store.setJSON("daten", { rev: rev + 1, daten }, cur ? { onlyIfMatch: cur.etag } : { onlyIfNew: true });
  if (res?.modified === false) return Response.json(await store.get("daten", { type: "json" }), { status: 409 });
  return Response.json({ rev: rev + 1 });
};

export const config: Config = { path: "/api/sync", method: ["GET", "PUT"] };
