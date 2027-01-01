import { getStore } from "@netlify/blobs";
import { createHash, timingSafeEqual } from "node:crypto";

const MAX_BYTES = 8 * 1024 * 1024;
const fallos = new Map();

function hacia(estado, cuerpo, extra) {
  return new Response(cuerpo, { status: estado, headers: Object.assign({ "cache-control": "no-store", "x-content-type-options": "nosniff" }, extra || {}) });
}
function igual(a, b) {
  const x = createHash("sha256").update(a).digest();
  const y = createHash("sha256").update(b).digest();
  return timingSafeEqual(x, y);
}

export default async (req, context) => {
  const clave = Netlify.env.get("DB_TOKEN") || "";
  if (clave.length < 24) return hacia(500, "Falta DB_TOKEN (minimo 24 caracteres)");

  const propio = new URL(req.url).origin;
  const extra = Netlify.env.get("ALLOWED_ORIGIN") || "";
  const origen = req.headers.get("origin");
  const cors = {};
  if (origen) {
    if (origen !== propio && origen !== extra) return hacia(403, "Origen no permitido");
    cors["access-control-allow-origin"] = origen;
    cors["vary"] = "Origin";
  }
  if (req.method === "OPTIONS") {
    cors["access-control-allow-methods"] = "GET, PUT";
    cors["access-control-allow-headers"] = "authorization, content-type";
    cors["access-control-max-age"] = "600";
    return hacia(204, "", cors);
  }

  const ip = (context && context.ip) || req.headers.get("x-nf-client-connection-ip") || "desconocida";
  const f = fallos.get(ip);
  if (f && f.n >= 10 && Date.now() - f.t < 15 * 60 * 1000) {
    return hacia(429, "Demasiados intentos. Espera unos minutos.", Object.assign({ "retry-after": "900" }, cors));
  }
  if (!igual(req.headers.get("authorization") || "", "Bearer " + clave)) {
    fallos.set(ip, { n: (f && Date.now() - f.t < 15 * 60 * 1000 ? f.n : 0) + 1, t: Date.now() });
    return hacia(401, "No autorizado", cors);
  }
  fallos.delete(ip);

  const code = new URL(req.url).searchParams.get("code") || "hotel";
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(code)) return hacia(400, "Codigo no valido", cors);
  const store = getStore("cocina");

  if (req.method === "GET") {
    const dato = await store.get(code);
    return dato ? hacia(200, dato, Object.assign({ "content-type": "application/json" }, cors)) : hacia(404, "", cors);
  }
  if (req.method === "PUT") {
    const largo = parseInt(req.headers.get("content-length") || "0", 10);
    if (largo > MAX_BYTES) return hacia(413, "Demasiado grande", cors);
    const texto = await req.text();
    if (texto.length > MAX_BYTES) return hacia(413, "Demasiado grande", cors);
    let obj;
    try { obj = JSON.parse(texto); } catch (e) { return hacia(400, "JSON no valido", cors); }
    if (!obj || typeof obj !== "object" || obj.app !== "cocinaHotel" || typeof obj.colls !== "object") {
      return hacia(400, "Formato no valido", cors);
    }
    await store.set(code, texto);
    return hacia(200, "ok", cors);
  }
  return hacia(405, "Metodo no permitido", cors);
};

export const config = { path: "/api/db" };
