import https from "node:https";
import zlib from "node:zlib";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

// Lee una receta de una página web (datos estándar schema.org/Recipe) y devuelve JSON.
// Protecciones: solo https, nada de direcciones internas (SSRF), tamaño y tiempo máximos,
// límite de peticiones por IP y solo desde la propia web.

const MAX_BYTES = 1500000;
const MAX_TEXT = 12000;
const LIMITE = 30;
const VENTANA = 10 * 60 * 1000;
const usos = new Map();

function hacia(estado, cuerpo, extra) {
  const json = typeof cuerpo === "object";
  return new Response(json ? JSON.stringify(cuerpo) : cuerpo, {
    status: estado,
    headers: Object.assign({ "content-type": json ? "application/json; charset=utf-8" : "text/plain; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" }, extra || {}),
  });
}

export function ipPrivada(ip) {
  const v = isIP(ip);
  if (v === 4) {
    const [a, b] = ip.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
  }
  if (v === 6) {
    const s = ip.toLowerCase();
    const m = s.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (m) return ipPrivada(m[1]);
    if (s === "::" || s === "::1" || /^f[cd]/.test(s) || /^fe[89ab]/.test(s) || /^ff/.test(s) || s.startsWith("64:ff9b:") || s.startsWith("2001:db8") || s.startsWith("::ffff:")) return true;
    return false;
  }
  return true;
}

export async function validarUrl(texto) {
  let u;
  try { u = new URL(texto); } catch (e) { throw new Error("La dirección no es válida"); }
  if (u.protocol !== "https:") throw new Error("Solo se admiten direcciones https");
  if (u.username || u.password) throw new Error("Dirección no permitida");
  if (u.port && u.port !== "443") throw new Error("Dirección no permitida");
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host)) throw new Error("Usa el nombre de la web, no una IP");
  if (!host.includes(".") || /(^|\.)(localhost|local|internal|lan|home|corp)$/i.test(host)) throw new Error("Dirección no permitida");
  const res = await lookup(host, { all: true });
  if (!res.length || res.some(r => ipPrivada(r.address))) throw new Error("Dirección no permitida");
  return { url: u, ip: res[0].address, family: res[0].family };
}

export function pedir(v, cuerpoMax) {
  return new Promise((ok, ko) => {
    const req = https.request({
      protocol: "https:", hostname: v.url.hostname, port: v.url.port || 443, path: v.url.pathname + v.url.search, method: "GET", timeout: 8000,
      servername: v.url.hostname,
      lookup: (h, o, cb) => (o && o.all ? cb(null, [{ address: v.ip, family: v.family }]) : cb(null, v.ip, v.family)),
      headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36", accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "accept-language": "es,en;q=0.8", "accept-encoding": "gzip, br" },
    }, res => {
      const loc = res.headers.location;
      if (res.statusCode >= 300 && res.statusCode < 400 && loc) { res.resume(); return ok({ redirect: new URL(loc, v.url).toString() }); }
      if (res.statusCode !== 200) { res.resume(); return ko(new Error("La web respondió con el código " + res.statusCode)); }
      const tipo = String(res.headers["content-type"] || "");
      if (!/html|xml/i.test(tipo)) { res.resume(); return ko(new Error("La dirección no es una página web")); }
      let s = res;
      const enc = String(res.headers["content-encoding"] || "").toLowerCase();
      if (enc === "gzip") s = res.pipe(zlib.createGunzip());
      else if (enc === "br") s = res.pipe(zlib.createBrotliDecompress());
      else if (enc && enc !== "identity") { res.resume(); return ko(new Error("Formato no admitido")); }
      const trozos = []; let n = 0;
      s.on("data", c => { n += c.length; if (n > cuerpoMax) { req.destroy(); ko(new Error("La página es demasiado grande")); } else trozos.push(c); });
      s.on("end", () => ok({ html: Buffer.concat(trozos).toString("utf8") }));
      s.on("error", () => ko(new Error("No se pudo leer la página")));
    });
    req.on("timeout", () => { req.destroy(); ko(new Error("La web tardó demasiado")); });
    req.on("error", () => ko(new Error("No se pudo abrir la página")));
    req.end();
  });
}

export async function descargar(texto) {
  let actual = texto;
  for (let i = 0; i < 4; i++) {
    const v = await validarUrl(actual);
    const r = await pedir(v, MAX_BYTES);
    if (r.html != null) return { html: r.html, url: v.url.toString() };
    actual = r.redirect;
  }
  throw new Error("Demasiadas redirecciones");
}

const limpia = (s, n) => String(s == null ? "" : s).replace(/<[^>]*>/g, " ").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&#(\d+);/g, (m, d) => { try { return String.fromCodePoint(+d); } catch (e) { return " "; } }).replace(/\s+/g, " ").trim().slice(0, n || 600);

function duracion(iso) {
  const m = String(iso || "").match(/^P(?:T)?(?:(\d+)D)?T?(?:(\d+)H)?(?:(\d+)M)?/i);
  if (!m) return "";
  const d = +m[1] || 0, h = +m[2] || 0, mi = +m[3] || 0;
  const t = [d ? d + " d" : "", h ? h + " h" : "", mi ? mi + " min" : ""].filter(Boolean).join(" ");
  return t;
}

function buscar(nodo, prof) {
  if (!nodo || prof > 6) return null;
  if (Array.isArray(nodo)) { for (const x of nodo) { const r = buscar(x, prof + 1); if (r) return r; } return null; }
  if (typeof nodo !== "object") return null;
  const t = nodo["@type"];
  if (t && (Array.isArray(t) ? t : [t]).some(x => String(x).toLowerCase() === "recipe")) return nodo;
  if (nodo["@graph"]) { const r = buscar(nodo["@graph"], prof + 1); if (r) return r; }
  if (nodo.mainEntity) return buscar(nodo.mainEntity, prof + 1);
  return null;
}

function pasos(x, out, prof) {
  if (!x || prof > 4 || out.length > 80) return;
  if (typeof x === "string") { const t = limpia(x, 700); if (t) out.push(t); return; }
  if (Array.isArray(x)) { x.forEach(y => pasos(y, out, prof + 1)); return; }
  if (typeof x === "object") {
    if (x.itemListElement) pasos(x.itemListElement, out, prof + 1);
    else { const t = limpia(x.text || x.name, 700); if (t) out.push(t); }
  }
}

export function extraer(html, urlPagina) {
  const bloques = [];
  const re = /<script[^>]*type=["']?application\/ld\+json["']?[^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html)) && bloques.length < 20) bloques.push(m[1]);
  for (const b of bloques) {
    let j;
    try { j = JSON.parse(b.replace(/^\s*<!\[CDATA\[|\]\]>\s*$/g, "").trim()); } catch (e) { continue; }
    const r = buscar(j, 0);
    if (!r) continue;
    const ing = (Array.isArray(r.recipeIngredient) ? r.recipeIngredient : Array.isArray(r.ingredients) ? r.ingredients : []).map(x => limpia(x, 300)).filter(Boolean).slice(0, 80);
    const st = []; pasos(r.recipeInstructions, st, 0);
    if (!ing.length) continue;
    const y = Array.isArray(r.recipeYield) ? r.recipeYield.join(" ") : r.recipeYield;
    const img = Array.isArray(r.image) ? r.image[0] : r.image;
    return {
      receta: {
        name: limpia(r.name, 160), yield: limpia(y, 80), ingredients: ing, steps: st,
        prep: duracion(r.prepTime), cook: duracion(r.cookTime), total: duracion(r.totalTime),
        image: typeof img === "string" ? img.slice(0, 500) : (img && typeof img.url === "string" ? img.url.slice(0, 500) : ""),
        source: urlPagina,
      },
    };
  }
  const titulo = limpia((html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1], 160);
  const cuerpo = html.replace(/<(script|style|noscript|svg|nav|footer|header|form)[\s\S]*?<\/\1>/gi, " ").replace(/<\/(p|div|li|h\d|tr|br)>/gi, "\n").replace(/<br\s*\/?>/gi, "\n");
  const texto = cuerpo.replace(/<[^>]*>/g, " ").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n").trim().slice(0, MAX_TEXT);
  return { texto: (titulo ? titulo + "\n" : "") + texto, titulo };
}

let cargar = descargar;
export const _t = { poner(f) { cargar = f || descargar; }, usos };

export default async (req, context) => {
  const propio = new URL(req.url).origin;
  const extra = Netlify.env.get("ALLOWED_ORIGIN") || "";
  const origen = req.headers.get("origin");
  const sitio = req.headers.get("sec-fetch-site");
  const cors = {};
  if (origen) {
    if (origen !== propio && origen !== extra) return hacia(403, "Origen no permitido");
    cors["access-control-allow-origin"] = origen; cors["vary"] = "Origin";
  } else if (sitio === "cross-site") return hacia(403, "Origen no permitido");
  if (req.method === "OPTIONS") {
    cors["access-control-allow-methods"] = "GET"; cors["access-control-max-age"] = "600";
    return hacia(204, "", cors);
  }
  if (req.method !== "GET") return hacia(405, "Método no permitido", cors);

  const ip = (context && context.ip) || req.headers.get("x-nf-client-connection-ip") || "desconocida";
  const ahora = Date.now();
  const u = (usos.get(ip) || []).filter(t => ahora - t < VENTANA);
  if (u.length >= LIMITE) return hacia(429, { error: "Demasiadas peticiones. Espera unos minutos." }, Object.assign({ "retry-after": "600" }, cors));
  u.push(ahora); usos.set(ip, u);
  if (usos.size > 5000) for (const [k, v] of usos) if (!v.some(t => ahora - t < VENTANA)) usos.delete(k);

  const dir = new URL(req.url).searchParams.get("u") || "";
  if (!dir || dir.length > 2000) return hacia(400, { error: "Falta la dirección de la receta" }, cors);
  try {
    const r = await cargar(dir);
    return hacia(200, extraer(r.html, r.url), cors);
  } catch (e) {
    return hacia(502, { error: e && e.message ? String(e.message).slice(0, 200) : "No se pudo leer la receta" }, cors);
  }
};
