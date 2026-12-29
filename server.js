// Dashboard Cámaras V — servidor self-hosted con login por perfiles.
// Node puro (sin dependencias). Sesiones por cookie firmada, contraseñas con hash (scrypt).
//
// Flujo de cuentas:
//  - El admin crea un usuario (queda "pendiente") y obtiene un CÓDIGO de activación.
//  - La persona entra por primera vez con usuario + código y define SU contraseña.
//  - Cada usuario puede cambiar su contraseña. El admin puede resetear/borrar perfiles.
//
// Variables de entorno:
//  - UPLOAD_SECRET : secreto para POST /api/upload (la tarea de Windows)
//  - ADMIN_USER    : nombre del admin (default "admin")
//  - ADMIN_PASS    : contraseña inicial del admin (se siembra la 1a vez)
//  - SESSION_SECRET: (opcional) clave para firmar cookies; si falta se genera y persiste

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');

const PORT          = process.env.PORT || 8080;
const DATA_FILE     = process.env.DATA_FILE || '/data/camaras.xlsx';
const LINKS_FILE    = process.env.LINKS_FILE || '/data/hyperlinks.json';
const STATUS_FILE   = process.env.STATUS_FILE || '/data/statuses.json';
const STATUS_LOG    = process.env.STATUS_LOG  || '/data/status_log.jsonl';
const PHOTOS_DIR    = process.env.PHOTOS_DIR  || '/data/photos';
// Las fotos borradas desde el portal se mueven acá (no se eliminan), por si hay que recuperarlas.
const PHOTOS_TRASH  = path.join(path.dirname(PHOTOS_DIR), 'photos_borradas');
// Cámaras de fases/olas anteriores (solo consulta): { "<ola>": { cargado, puntos: [...] } }
const FASES_FILE    = process.env.FASES_FILE  || '/data/fases.json';
const MAX_PHOTO_MB  = parseInt(process.env.MAX_PHOTO_MB || '10', 10);

// SMTP para notificaciones (opcional; si SMTP_HOST no está, no envía)
const SMTP_HOST     = process.env.SMTP_HOST || '';
const SMTP_PORT     = parseInt(process.env.SMTP_PORT || '587', 10);
const SMTP_USER     = process.env.SMTP_USER || '';
const SMTP_PASS     = process.env.SMTP_PASS || '';
const SMTP_FROM     = process.env.SMTP_FROM || SMTP_USER;
const NOTIFY_TO     = (process.env.NOTIFY_TO || '').split(',').map(s => s.trim()).filter(Boolean);
const DASHBOARD_URL = process.env.DASHBOARD_URL || 'https://camaraseg.pilar.gov.ar';
const USERS_FILE    = process.env.USERS_FILE || '/data/users.json';
const SECRET_FILE   = '/data/.session_secret';
const UPLOAD_SECRET = process.env.UPLOAD_SECRET || '';
const ADMIN_USER    = (process.env.ADMIN_USER || 'admin').trim().toLowerCase();
const ADMIN_PASS    = process.env.ADMIN_PASS || '';

// Normaliza nombres de usuario (sin distinguir mayúsculas ni espacios)
const norm = u => String(u || '').trim().toLowerCase();

const PUBLIC_DIR  = __dirname;
const XLSX_TYPE   = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
const COOKIE      = 'camsess';
const SESSION_TTL = 12 * 60 * 60 * 1000; // 12 horas

// ─── Secreto de sesión (persistente) ────────────────────────
function getSessionSecret() {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  try { return fs.readFileSync(SECRET_FILE, 'utf8'); } catch {}
  const s = crypto.randomBytes(32).toString('hex');
  try { fs.mkdirSync(path.dirname(SECRET_FILE), { recursive: true }); fs.writeFileSync(SECRET_FILE, s); } catch {}
  return s;
}
const SESSION_SECRET = getSessionSecret();

// ─── Almacén de usuarios ─────────────────────────────────────
function loadUsers() {
  try { return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')); } catch { return { users: {} }; }
}
function saveUsers() {
  fs.mkdirSync(path.dirname(USERS_FILE), { recursive: true });
  const tmp = USERS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(DB, null, 2));
  fs.renameSync(tmp, USERS_FILE);
}
const DB = loadUsers();
if (!DB.users) DB.users = {};

function hashWith(secret, salt) { return crypto.scryptSync(String(secret), salt, 64).toString('hex'); }
function setSecretField(obj, prefix, value) {
  const salt = crypto.randomBytes(16).toString('hex');
  obj[prefix + 'Salt'] = salt;
  obj[prefix + 'Hash'] = hashWith(value, salt);
}
function checkSecretField(obj, prefix, value) {
  const h = obj[prefix + 'Hash'], s = obj[prefix + 'Salt'];
  if (!h || !s) return false;
  const a = Buffer.from(hashWith(value, s), 'hex'), b = Buffer.from(h, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Sembrar admin la primera vez (o si aún no tiene contraseña)
(function ensureAdmin() {
  const existing = DB.users[ADMIN_USER];
  if (ADMIN_PASS && (!existing || !existing.passHash)) {
    const u = existing || {};
    u.isAdmin = true; u.pending = false;
    setSecretField(u, 'pass', ADMIN_PASS);
    DB.users[ADMIN_USER] = u;
    saveUsers();
  } else if (existing) {
    existing.isAdmin = true; // el admin siempre es admin
  }
})();

// ─── Sesiones (cookie firmada, sin estado en servidor) ───────
function makeSession(user) {
  const payload = Buffer.from(JSON.stringify({ u: user, e: Date.now() + SESSION_TTL })).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return payload + '.' + sig;
}
function readSession(req) {
  const raw = (req.headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith(COOKIE + '='));
  if (!raw) return null;
  const val = raw.slice(COOKIE.length + 1);
  const dot = val.lastIndexOf('.');
  if (dot < 0) return null;
  const payload = val.slice(0, dot), sig = val.slice(dot + 1);
  const expect = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  const a = Buffer.from(sig), b = Buffer.from(expect);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let data; try { data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')); } catch { return null; }
  if (!data || data.e < Date.now()) return null;
  const u = DB.users[data.u];
  if (!u) return null;
  return { username: data.u, isAdmin: !!u.isAdmin, isTecnico: !u.isAdmin && !!u.isTecnico,
           // Usuario de un ISP: solo ve (y, si es técnico, solo modifica) los puntos de ese ISP.
           isp: (!u.isAdmin && ISP_LIST.includes(u.isp)) ? u.isp : '',
           // Auditor QA global: ve todo y carga QA (estado + motivo), observaciones y fotos en cualquier punto.
           isQA: !u.isAdmin && !!u.isQA,
           // ISP donde el usuario opera (postes, gabinete, energizado, conectividad ISP, N° de servicio).
           // Usuario de un ISP: opera en el suyo. Si no está limitado a un ISP, puede operar en varios (u.ops).
           ops: u.isAdmin ? [] : (ISP_LIST.includes(u.isp) ? [u.isp] : (Array.isArray(u.ops) ? u.ops.filter(i => ISP_LIST.includes(i)) : [])) };
}
function setSessionCookie(res, user) {
  res.setHeader('Set-Cookie', `${COOKIE}=${makeSession(user)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL / 1000}`);
}
function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`);
}

// ─── Utilidades HTTP ─────────────────────────────────────────
function json(res, code, obj) { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(obj)); }
function redirect(res, loc) { res.writeHead(302, { Location: loc }); res.end(); }
function serveFile(res, file, type) {
  const fp = path.join(PUBLIC_DIR, file);
  if (!fs.existsSync(fp)) { res.writeHead(404); return res.end('not found'); }
  res.writeHead(200, { 'Content-Type': type });
  res.end(fs.readFileSync(fp));
}
function readBody(req, limit = 25 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', c => { size += c.length; if (size > limit) { reject(new Error('too large')); req.destroy(); return; } chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
async function readJson(req) { if (req._jsonBody) return req._jsonBody; try { return JSON.parse((await readBody(req)).toString('utf8')); } catch { return {}; } }

// ── Extraer hyperlinks de la columna "PDF URL" del xlsx ──
// Devuelve {[id]: url}. Silenciosa: si algo falla, devuelve {}.
function extractHyperlinks(xlsxBuf) {
  try {
    // 1. Enumerar entradas del ZIP central
    let eocd = -1;
    for (let i = xlsxBuf.length - 22; i >= Math.max(0, xlsxBuf.length - 65558); i--) {
      if (xlsxBuf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) return {};
    const cdOff = xlsxBuf.readUInt32LE(eocd + 16);
    const nEnt  = xlsxBuf.readUInt16LE(eocd + 10);
    const entries = {};
    let off = cdOff;
    for (let i = 0; i < nEnt; i++) {
      if (xlsxBuf.readUInt32LE(off) !== 0x02014b50) break;
      const method = xlsxBuf.readUInt16LE(off + 10);
      const compSz = xlsxBuf.readUInt32LE(off + 20);
      const nameLen = xlsxBuf.readUInt16LE(off + 28);
      const extraLen = xlsxBuf.readUInt16LE(off + 30);
      const commentLen = xlsxBuf.readUInt16LE(off + 32);
      const localOff = xlsxBuf.readUInt32LE(off + 42);
      const name = xlsxBuf.slice(off + 46, off + 46 + nameLen).toString('utf8');
      const lfhNameLen = xlsxBuf.readUInt16LE(localOff + 26);
      const lfhExtra = xlsxBuf.readUInt16LE(localOff + 28);
      const dataStart = localOff + 30 + lfhNameLen + lfhExtra;
      const raw = xlsxBuf.slice(dataStart, dataStart + compSz);
      entries[name] = () => method === 0 ? raw : zlib.inflateRawSync(raw);
      off += 46 + nameLen + extraLen + commentLen;
    }
    if (!entries['xl/worksheets/sheet1.xml'] || !entries['xl/worksheets/_rels/sheet1.xml.rels']) return {};

    const sheetXml = entries['xl/worksheets/sheet1.xml']().toString('utf8');
    const relsXml  = entries['xl/worksheets/_rels/sheet1.xml.rels']().toString('utf8');
    const sharedXml = entries['xl/sharedStrings.xml'] ? entries['xl/sharedStrings.xml']().toString('utf8') : '';

    // 2. rId -> URL
    const rels = {};
    for (const m of relsXml.matchAll(/<Relationship\s+[^>]*Id="([^"]+)"[^>]*Target="([^"]+)"[^>]*TargetMode="External"[^>]*>/g)) {
      rels[m[1]] = m[2].replace(/&amp;/g,'&');
    }
    // 3. Shared strings (para leer IDs que sean string en col A)
    const sst = [];
    for (const m of sharedXml.matchAll(/<si>([\s\S]*?)<\/si>/g)) {
      const txt = [...m[1].matchAll(/<t[^>]*>([\s\S]*?)<\/t>/g)].map(t => t[1]).join('');
      sst.push(txt.replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>'));
    }
    // Helper: dado el XML de una celda, devuelve { ref, val } con val resuelto vía sst si es tipo 's'.
    function readCell(xml) {
      const ref = (xml.match(/\br="([^"]+)"/) || [])[1];
      const t   = (xml.match(/\bt="([^"]+)"/) || [])[1];
      const vm  = xml.match(/<v>([\s\S]*?)<\/v>/);
      if (!ref || !vm) return null;
      const raw = vm[1];
      const val = t === 's' ? (sst[parseInt(raw)] || '') : raw;
      return { ref, val };
    }
    // 4. Descubrir letra de la columna "PDF URL" leyendo la fila 1
    const firstRow = sheetXml.match(/<row[^>]*r="1"[^>]*>([\s\S]*?)<\/row>/);
    let pdfCol = null;
    if (firstRow) {
      for (const cm of firstRow[1].matchAll(/<c\s[^>]*>[\s\S]*?<\/c>/g)) {
        const c = readCell(cm[0]);
        if (!c) continue;
        if (/pdf/i.test(c.val)) { pdfCol = c.ref.match(/^[A-Z]+/)[0]; break; }
      }
    }
    if (!pdfCol) return {};
    // 5. Recorrer <hyperlink ref="..." r:id="..."/> y quedarme con los de la columna PDF
    const hyperlinks = {};
    for (const hm of sheetXml.matchAll(/<hyperlink\s+[^>]*ref="([A-Z]+\d+)"[^>]*r:id="([^"]+)"[^>]*\/?>/g)) {
      const ref = hm[1], rid = hm[2];
      const colLetter = ref.match(/^[A-Z]+/)[0];
      if (colLetter !== pdfCol) continue;
      const rowNum = parseInt(ref.match(/\d+$/)[0]);
      const url = rels[rid]; if (!url) continue;
      // Buscar el ID (columna A) de esa fila
      const rowMatch = sheetXml.match(new RegExp('<row[^>]*r="' + rowNum + '"[^>]*>([\\s\\S]*?)</row>'));
      if (!rowMatch) continue;
      const aXml = rowMatch[1].match(/<c\s[^>]*r="A\d+"[^>]*>[\s\S]*?<\/c>/);
      if (!aXml) continue;
      const a = readCell(aXml[0]);
      if (!a) continue;
      const idKey = String(a.val).replace('.0','').trim();
      if (idKey) hyperlinks[idKey] = url;
    }
    return hyperlinks;
  } catch (e) {
    console.log('[extractHyperlinks] error:', e.message);
    return {};
  }
}

// Para /api/upload: acepta bytes crudos o JSON {b64|$content|content}
function normalizeUpload(body) {
  if (body.length && body[0] === 0x7b) {
    try { const o = JSON.parse(body.toString('utf8')); const s = o.b64 || o.$content || o.content; if (typeof s === 'string') return Buffer.from(s, 'base64'); } catch {}
  }
  return body;
}

// ── Estados de puntos (persistentes, con auditoría) ──
// Estructura /data/statuses.json:
//   { "<id>": { "<field>": { value, by, at } } }
// field es hoy solo "estadoConect" (con|sin), pero está pensado para agregar más.
function loadStatuses() {
  try { return JSON.parse(fs.readFileSync(STATUS_FILE, 'utf8')); } catch { return {}; }
}
// ─── Alcance por ISP ─────────────────────────────────────────
// Un usuario con "isp" asignado solo recibe las filas/estados/fotos de los puntos de su ISP.
// El ISP de un punto es el asignado en el panel (statuses[id].isp, incluso vacío) o, si no hay,
// la columna ISP del Excel. El filtrado se hace en el servidor: el resto de los datos nunca sale.
const ISP_LIST = ['BIBOP', 'F2H', 'TELVISO', 'METROTEL'];

// ─── Chat (conversaciones entre usuarios) ────────────────────
const CHAT_FILE = process.env.CHAT_FILE || '/data/chat.json';
function loadChat() {
  try { const c = JSON.parse(fs.readFileSync(CHAT_FILE, 'utf8')); if (c && c.convs) return c; } catch {}
  return { seq: 0, convs: {} };
}
const CHAT = loadChat();
function saveChat() {
  fs.mkdirSync(path.dirname(CHAT_FILE), { recursive: true });
  const tmp = CHAT_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(CHAT));
  fs.renameSync(tmp, CHAT_FILE);
}
// ─── Entrega de cámaras para configurar (solo Técnica y admin) ───
// Una fila por cámara: { n, proyecto, tipo, serie, fEntrega, fConfig, camId, fFiberco, fInstal, obs, by, at }
const ENTREGAS_FILE = process.env.ENTREGAS_FILE || path.join(path.dirname(STATUS_FILE), 'entregas.json');
const ENTREGAS_LOG  = path.join(path.dirname(ENTREGAS_FILE), 'entregas_log.jsonl');
const ENT_FECHAS = ['fEntrega', 'fConfig', 'fFiberco', 'fInstal'];
const ENT_TEXTOS = { proyecto: 10, tipo: 40, serie: 40, camId: 30, obs: 500 };
const ENT_CAMPOS = [...Object.keys(ENT_TEXTOS), ...ENT_FECHAS];
const ENTREGAS = (() => {
  if (!fs.existsSync(ENTREGAS_FILE)) return { seq: 0, filas: [] };
  try { const e = JSON.parse(fs.readFileSync(ENTREGAS_FILE, 'utf8')); if (e && Array.isArray(e.filas)) return e; } catch {}
  // Archivo dañado: se guarda aparte para no pisarlo.
  try { fs.copyFileSync(ENTREGAS_FILE, ENTREGAS_FILE + '.danado-' + Date.now()); } catch {}
  return { seq: 0, filas: [] };
})();
function saveEntregas() {
  fs.mkdirSync(path.dirname(ENTREGAS_FILE), { recursive: true });
  const tmp = ENTREGAS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(ENTREGAS));
  fs.renameSync(tmp, ENTREGAS_FILE);
}
function logEntrega(o) { try { fs.appendFileSync(ENTREGAS_LOG, JSON.stringify({ ts: new Date().toISOString(), ...o }) + '\n'); } catch (e) { console.log('[entregas log]', e.message); } }
// Devuelve { campos } ya limpios o { error }.
function limpiarEntrega(src) {
  const campos = {};
  for (const k of ENT_CAMPOS) {
    if (!src || src[k] === undefined) continue;
    let v = String(src[k] == null ? '' : src[k]).trim();
    if (ENT_FECHAS.includes(k)) {
      if (v && (!/^20\d\d-\d\d-\d\d$/.test(v) || isNaN(Date.parse(v)) || new Date(v).toISOString().slice(0, 10) !== v)) return { error: 'Fecha inválida: ' + v.slice(0, 20) };
    } else {
      if (v.length > ENT_TEXTOS[k]) return { error: 'El texto es demasiado largo (máximo ' + ENT_TEXTOS[k] + ')' };
      if (k === 'serie' || k === 'camId') v = v.toUpperCase();
      if (k === 'proyecto' && v && !/^\d{1,6}$/.test(v)) return { error: 'El ID del proyecto tiene que ser un número' };
    }
    campos[k] = v;
  }
  return { campos };
}
// Dos filas no pueden tener el mismo N° de serie ni el mismo ID de cámara.
function entregaRepetida(campos, n) {
  for (const [k, nom] of [['serie', 'N° de serie'], ['camId', 'ID de cámara']]) {
    const r = campos[k] && ENTREGAS.filas.find(f => f.n !== n && f[k] === campos[k]);
    if (r) return `El ${nom} ${campos[k]} ya está cargado en la fila ${r.n}`;
  }
  return '';
}

// Quién ve y completa la solapa: los admin y los tildados en Admin → Usuarios (u.verEntregas).
// Si nunca se tocó el tilde: los técnicos y tecnicacom. Un usuario limitado a un ISP nunca la ve.
const veEntregas = name => {
  const u = DB.users[name]; if (!u) return false;
  if (u.isAdmin) return true;
  if (ISP_LIST.includes(u.isp)) return false;
  return typeof u.verEntregas === 'boolean' ? u.verEntregas : (!!u.isTecnico || name === 'tecnicacom');
};

// Importa filas de la planilla: agrega las nuevas y, en las que ya están (mismo N° de serie o,
// si falta, mismo ID de cámara), completa solo los datos vacíos. Nunca pisa ni borra algo cargado.
function importarEntregas(lista, by) {
  const at = new Date().toISOString(), errores = [];
  let nuevas = 0, completadas = 0, yaEstaban = 0;
  for (const src of (Array.isArray(lista) ? lista.slice(0, 2000) : [])) {
    const { campos, error } = limpiarEntrega(src);
    const nom = (src && (src.serie || src.camId || src.proyecto)) || 'sin datos';
    if (error) { errores.push(`${nom}: ${error}`); continue; }
    if (!Object.values(campos).some(Boolean)) continue;
    const igual = f => ENT_CAMPOS.every(k => (f[k] || '') === (campos[k] || ''));
    const fila = (campos.serie && ENTREGAS.filas.find(f => f.serie === campos.serie))
      || (campos.camId && ENTREGAS.filas.find(f => f.camId === campos.camId && (!f.serie || !campos.serie)))
      || (!campos.serie && !campos.camId && ENTREGAS.filas.find(igual));
    const next = {};
    for (const k of Object.keys(campos)) if (campos[k] && !(fila && fila[k])) next[k] = campos[k];
    if (fila && !Object.keys(next).length) { yaEstaban++; continue; }
    const rep = entregaRepetida(next, fila ? fila.n : 0);
    if (rep) { errores.push(`${nom}: ${rep}`); continue; }
    const f = fila || { n: ++ENTREGAS.seq };
    Object.assign(f, next, { by, at });
    if (fila) completadas++; else { ENTREGAS.filas.push(f); nuevas++; }
    logEntrega({ by, accion: fila ? 'completada' : 'importada', n: f.n, prev: {}, next });
  }
  if (nuevas || completadas) saveEntregas();
  return { ok: true, nuevas, completadas, yaEstaban, errores };
}

// Etiqueta del perfil para mostrar en el chat (ej. "ISP F2H · Técnico")
function rolDe(name) {
  const u = DB.users[name]; if (!u) return 'Usuario eliminado';
  if (u.isAdmin) return 'Administrador';
  const p = [];
  if (ISP_LIST.includes(u.isp)) p.push('ISP ' + u.isp);
  if (u.isTecnico) p.push('Técnico');
  if (u.isQA) p.push('Auditor QA');
  return p.join(' · ') || 'Usuario';
}
let _XL = null;
const idOfCell = v => String(v == null ? '' : v).replace('.0', '').trim();
function loadExcelAoa() {
  try {
    const st = fs.statSync(DATA_FILE);
    if (_XL && _XL.mtime === st.mtimeMs) return _XL;
    const XLSX = require('xlsx');
    const wb = XLSX.read(fs.readFileSync(DATA_FILE), { type: 'buffer' });
    const ws = wb.Sheets[wb.SheetNames[0]];
    const aoa = XLSX.utils.sheet_to_json(ws, { header: 1, raw: true, defval: null });
    const head = aoa[0] || [];
    const ispIdx = head.findIndex(h => String(h == null ? '' : h).trim().toLowerCase() === 'isp');
    _XL = { mtime: st.mtimeMs, aoa, ispIdx };
    return _XL;
  } catch (e) { console.log('[excel aoa] error:', e.message); return null; }
}
function idsForIsp(isp) {
  const set = new Set(), seen = new Set();
  const xl = loadExcelAoa(), ss = loadStatuses();
  if (xl) for (let i = 1; i < xl.aoa.length; i++) {
    const row = xl.aoa[i] || [];
    const id = idOfCell(row[0]);
    if (!/^\d{4}$/.test(id)) continue;
    seen.add(id);
    const ov = ss[id] && ss[id].isp;
    const v = ov ? String(ov.value || '') : (xl.ispIdx >= 0 ? String(row[xl.ispIdx] == null ? '' : row[xl.ispIdx]) : '');
    if (v.trim().toUpperCase() === isp) set.add(id);
  }
  // Puntos que solo existen en el panel (no están en el Excel)
  for (const id of Object.keys(ss)) {
    if (!seen.has(id) && ss[id] && ss[id].isp && String(ss[id].isp.value || '').trim().toUpperCase() === isp) set.add(id);
  }
  return set;
}
// Excel reducido: encabezado + solo las filas del ISP (hoja nueva, sin el resto de las hojas).
function excelForIds(allowed) {
  const XLSX = require('xlsx');
  const xl = loadExcelAoa();
  if (!xl) return null;
  const out = [xl.aoa[0] || []];
  for (let i = 1; i < xl.aoa.length; i++) {
    const row = xl.aoa[i] || [];
    if (allowed.has(idOfCell(row[0]))) out.push(row);
  }
  const wb = XLSX.utils.book_new();
  XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(out), 'Datos');
  return XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' });
}
function pickIds(obj, allowed) {
  const out = {};
  for (const k of Object.keys(obj || {})) if (allowed.has(String(k))) out[k] = obj[k];
  return out;
}
// Los ISP ven los lotes ya habilitados (Lote 1 y Lote 2); el resto lo ven como "A adjudicar".
const LOTES_VISIBLES_ISP = new Set(['Lote 1', 'Lote 2']);
// Orden propuesto de instalación de gabinetes (campo ordenIsp): qué ISP lo cargan y en qué lote.
const ORDEN_ISPS = ['F2H', 'BIBOP'];
// Usuarios que solo VEN el mapa de orden de gabinetes (ambos ISP), sin poder cargar números.
const ORDEN_VER = ['fiberco', 'fernando', 'cordoba', 'herrera'];
// Ricardo Gutierrez: por usuario (rgutierrez, ricardo.gutierrez…) o por el email de su cuenta.
const veOrdenPorNombre = (u, email) => ORDEN_VER.some(n => String(u || '').toLowerCase().includes(n))
  || /^r(icardo)?[._ -]?gutierrez/i.test(String(u || '')) || /^rgutierrez@/i.test(String(email || '').trim());
// Lo que se tilda en Admin → Usuarios (u.verOrden) manda; si nunca se tocó, vale la regla por nombre.
const veOrden = name => {
  const u = DB.users[name]; if (!u || u.isAdmin || ISP_LIST.includes(u.isp)) return false;
  return typeof u.verOrden === 'boolean' ? u.verOrden : veOrdenPorNombre(name, u.email);
};
const ORDEN_LOTE = 'Lote 2';
const maskLote = v => (v && !LOTES_VISIBLES_ISP.has(v) ? 'A adjudicar' : v);
function maskStatusesForIsp(obj) {
  const out = {};
  for (const id of Object.keys(obj)) {
    const st = obj[id];
    out[id] = (st && st.lote && st.lote.value) ? { ...st, lote: { ...st.lote, value: maskLote(String(st.lote.value)) } } : st;
  }
  return out;
}

// Gabinetes instalados, en orden de instalación: [{ id, at, vandalizado }].
// La fecha es la última vez que pasó de "no instalado" a "instalado" según el historial: que lo
// vandalicen y lo reparen no la cambia. Sin historial del punto se usa la fecha del estado actual.
function gabinetesInstalados() {
  const all = loadStatuses(), desde = {};
  let lineas = [];
  try { lineas = fs.readFileSync(STATUS_LOG, 'utf8').split('\n'); } catch {}
  for (const l of lineas) {
    if (!l.includes('"gabineteEstado"')) continue;
    let e; try { e = JSON.parse(l); } catch { continue; }
    if (e.field !== 'gabineteEstado') continue;
    if (e.next === 'si') desde[e.id] = desde[e.id] || e.ts;
    else if (e.next !== 'vandalizado') delete desde[e.id];
  }
  const out = [];
  for (const id of Object.keys(all)) {
    const g = all[id].gabineteEstado, v = g && g.value;
    if (v !== 'si' && !(v === 'vandalizado' && desde[id])) continue;
    if (all[id].sinGabinete && all[id].sinGabinete.value === 'si') continue;
    out.push({ id, at: desde[id] || g.at || '', vandalizado: v === 'vandalizado' });
  }
  return out.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : a.id < b.id ? -1 : 1));
}

// Corrección de ubicación "lat, lon" (decimal, dentro de la zona de Pilar) que manda sobre el Excel; '' = quitar.
function coordsValidas(value) {
  if (value === '') return true;
  const m = value.match(/^\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*$/);
  return !!m && +m[1] > -35.5 && +m[1] < -33.5 && +m[2] > -60 && +m[2] < -58;
}

function saveStatuses(obj) {
  fs.mkdirSync(path.dirname(STATUS_FILE), { recursive: true });
  const tmp = STATUS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2));
  fs.renameSync(tmp, STATUS_FILE);
}
// ── Planos PDF servidos por el portal ──
// Los links del Excel apuntan al OneDrive personal de ODS y solo abren para quien tiene acceso
// con su cuenta de Microsoft. La PC que sincroniza sube una copia de "PDF RELEVAMIENTOS" acá.
const PDF_DIR = process.env.PDF_DIR || path.join(path.dirname(DATA_FILE), 'pdfs');
function nombrePdfValido(n) {
  n = String(n || '').normalize('NFC').trim();
  if (!n || n.length > 200 || /[\/\\\0]/.test(n) || n.startsWith('.') || !/\.pdf$/i.test(n)) return '';
  return n;
}
function loadLinks() { try { return JSON.parse(fs.readFileSync(LINKS_FILE, 'utf8')) || {}; } catch { return {}; } }
let _pdfIdx = null;
function pdfIndex() {
  if (_pdfIdx && Date.now() - _pdfIdx.at < 60 * 1000) return _pdfIdx;
  const porNombre = {}, porId = {};
  try {
    for (const f of fs.readdirSync(PDF_DIR)) {
      if (!/\.pdf$/i.test(f)) continue;
      porNombre[f.normalize('NFC').toLowerCase()] = f;
      const mm = f.match(/^id\s*(\d{3,6})\b/i);
      if (mm) (porId[mm[1]] = porId[mm[1]] || []).push(f);
    }
  } catch {}
  return (_pdfIdx = { at: Date.now(), porNombre, porId });
}
// Nombre de archivo al que apunta un link de OneDrive/SharePoint por ruta ('' si es un link de compartir).
function nombreDeLink(link) {
  try {
    const u = new URL(link);
    const p = u.searchParams.get('id') || (/\.pdf$/i.test(u.pathname) ? decodeURIComponent(u.pathname) : '');
    return p ? p.split('/').pop() : '';
  } catch { return ''; }
}
function pdfDeId(id) {
  const idx = pdfIndex();
  const n = nombreDeLink(loadLinks()[id] || '');
  // 1) el archivo exacto del link del Excel; 2) cualquier "ID <id> …pdf" de la carpeta (el más nuevo)
  let f = n && idx.porNombre[n.normalize('NFC').toLowerCase()];
  if (!f && idx.porId[id]) {
    f = idx.porId[id].slice().sort((a, b) => fs.statSync(path.join(PDF_DIR, b)).mtimeMs - fs.statSync(path.join(PDF_DIR, a)).mtimeMs)[0];
  }
  return f ? path.join(PDF_DIR, f) : '';
}

// ── Registro de accesos (solo lo consulta el admin) ──
// 'ingreso' = inició sesión con usuario y clave. 'visita' = volvió a usar el portal con la sesión
// abierta después de 30 min sin actividad. Así se ve quién entró aunque no haya cambiado nada.
const ACCESS_LOG = process.env.ACCESS_LOG || '/data/access_log.jsonl';
const VISITA_GAP = 30 * 60 * 1000;
const _ultimoUso = {};
function ipDe(req) {
  return String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || (req.socket && req.socket.remoteAddress) || '';
}
function logAcceso(user, tipo, req) {
  _ultimoUso[user] = Date.now();
  try {
    fs.mkdirSync(path.dirname(ACCESS_LOG), { recursive: true });
    fs.appendFileSync(ACCESS_LOG, JSON.stringify({ ts: new Date().toISOString(), user, tipo, ip: ipDe(req),
      nav: String(req.headers['user-agent'] || '').slice(0, 160) }) + '\n');
  } catch (e) { console.log('[accesos] error:', e.message); }
}
function marcarUso(user, req) {
  const prev = _ultimoUso[user];
  if (!prev || Date.now() - prev > VISITA_GAP) logAcceso(user, 'visita', req);
  else _ultimoUso[user] = Date.now();
}
// Al arrancar, toma el último uso de cada usuario para no duplicar visitas tras un reinicio.
try {
  for (const l of fs.readFileSync(ACCESS_LOG, 'utf8').split('\n').slice(-5000)) {
    try { const e = JSON.parse(l); if (e && e.user) _ultimoUso[e.user] = Date.parse(e.ts); } catch {}
  }
} catch {}

function appendLog(entry) {
  try {
    fs.mkdirSync(path.dirname(STATUS_LOG), { recursive: true });
    fs.appendFileSync(STATUS_LOG, JSON.stringify(entry) + '\n');
  } catch (e) { console.log('[log] error:', e.message); }
}

// ── Notificación por email (lazy: solo si SMTP está configurado) ──
let _mailer = null;
function getMailer() {
  if (_mailer) return _mailer;
  if (!SMTP_HOST) return null;
  try {
    const nodemailer = require('nodemailer');
    _mailer = nodemailer.createTransport({
      host: SMTP_HOST, port: SMTP_PORT, secure: SMTP_PORT === 465,
      auth: { user: SMTP_USER, pass: SMTP_PASS },
    });
    return _mailer;
  } catch (e) {
    console.log('[mail] nodemailer no disponible:', e.message);
    return null;
  }
}
// ── Mails de cuenta (mail propio de cada usuario: aviso de cambio de clave y recuperación) ──
const EMAIL_RE = /^[^\s@<>"',;]+@[^\s@<>"',;]+\.[^\s@<>"',;]{2,}$/;
const escHtml = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function maskEmail(e) {
  const [a, d] = String(e).split('@');
  return (a.length <= 2 ? a[0] + '*' : a.slice(0, 2) + '*'.repeat(Math.min(6, a.length - 2))) + '@' + d;
}
async function sendUserMail(to, subject, bodyHtml) {
  const mailer = getMailer();
  if (!mailer || !to) return false;
  const html = `<div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#1e293b;max-width:520px">
    <h2 style="font-size:17px;margin:0 0 12px">Proyecto Cámaras V — Municipalidad de Pilar</h2>${bodyHtml}
    <p style="color:#64748b;font-size:12px;margin-top:22px">Mail automático del dashboard (${escHtml(DASHBOARD_URL)}). No respondas este mensaje.</p></div>`;
  try { await mailer.sendMail({ from: SMTP_FROM, to, subject, html }); return true; }
  catch (e) { console.log('[mail cuenta] error:', e.message); return false; }
}
const fechaAR = () => new Date().toLocaleString('es-AR', { timeZone: 'America/Argentina/Buenos_Aires' });
function avisoCambioClave(user, u) {
  if (!u.email) return;
  sendUserMail(u.email, 'Tu contraseña fue cambiada — Cámaras V',
    `<p>Hola <b>${escHtml(user)}</b>:</p><p>La contraseña de tu usuario fue cambiada el <b>${fechaAR()}</b>.</p>
     <p>Si no fuiste vos, avisale de inmediato al administrador para que la resetee.</p>`);
}

const MOTIVO_LABEL = {
  onu_alarmada:       'ONU alarmada',
  fibra_cortada:      'Fibra cortada',
  sin_energia:        'Sin energía',
  vandalizado:        'Vandalizado',
  falla_enrutamiento: 'Falla de enrutamiento',
};
async function notifyEstadoChange({ id, prev, next, by, cam, motivo }) {
  const label = { con: 'Con servicio', sin: 'Sin servicio' };
  const prevL = label[prev] || 'sin dato';
  let nextL = label[next] || 'sin dato';
  if (next === 'sin' && motivo && MOTIVO_LABEL[motivo]) {
    nextL += ' · ' + MOTIVO_LABEL[motivo];
  }
  const line = `[notify] ID ${id}: ${prevL} → ${nextL}  (por ${by})`;
  console.log(line);
  const mailer = getMailer();
  if (!mailer || NOTIFY_TO.length === 0) return;
  const subject = `Cámaras · ID ${id}: ${prevL} → ${nextL}`;
  const dir = (cam && cam.dir) ? ` — ${cam.dir}` : '';
  const html = `
    <div style="font-family:Segoe UI,Arial,sans-serif;max-width:560px">
      <h2 style="margin:0 0 6px">Cambio de estado de conectividad</h2>
      <p style="color:#555;margin:0 0 18px">Portal ISP · Proyecto Cámaras V</p>
      <table style="border-collapse:collapse;font-size:14px">
        <tr><td style="color:#666;padding:4px 12px 4px 0">Punto</td><td><b>ID ${id}</b>${dir}</td></tr>
        <tr><td style="color:#666;padding:4px 12px 4px 0">Estado anterior</td><td>${prevL}</td></tr>
        <tr><td style="color:#666;padding:4px 12px 4px 0">Estado nuevo</td><td><b>${nextL}</b></td></tr>
        <tr><td style="color:#666;padding:4px 12px 4px 0">Cambiado por</td><td>${by}</td></tr>
        <tr><td style="color:#666;padding:4px 12px 4px 0">Cuando</td><td>${new Date().toLocaleString('es-AR')}</td></tr>
      </table>
      <p style="margin-top:22px"><a href="${DASHBOARD_URL}/isp" style="background:#4d8ef0;color:#fff;text-decoration:none;padding:9px 16px;border-radius:6px;font-size:13px">Abrir Portal ISP</a></p>
      <p style="color:#999;font-size:11px;margin-top:24px">Aviso automático — no responder a este correo.</p>
    </div>`;
  try {
    await mailer.sendMail({ from: SMTP_FROM, to: NOTIFY_TO.join(','), subject, html });
    console.log('[mail] enviado a', NOTIFY_TO.length, 'destinatarios');
  } catch (e) {
    console.log('[mail] error al enviar:', e.message);
  }
}

// Notificación cuando el gabinete pasa a "sin energía" (por marcado directo
// o por regla automática: conectividad instalada sin energía).
async function notifyGabinete({ id, field, prev, next, by, cam, autoGab }) {
  const isAuto = !!autoGab;
  const autoNext = isAuto ? autoGab.next : next;
  const reason = isAuto ? (autoGab.reason || '') : '';
  let title;
  if (isAuto) {
    if (autoNext === 'si')            title = 'Gabinete REPARADO — energía restaurada';
    else if (reason === 'vandalizado') title = 'Gabinete VANDALIZADO — sin energía';
    else                              title = 'Gabinete SIN ENERGÍA';
  } else {
    title = autoNext === 'no' ? 'Gabinete SIN ENERGÍA (manual)' : 'Gabinete con energía (manual)';
  }
  const line = `[notify-gab] ID ${id}: ${title} (por ${by}${isAuto ? ' + auto' : ''})`;
  console.log(line);
  const mailer = getMailer();
  if (!mailer || NOTIFY_TO.length === 0) return;
  const dir = (cam && cam.dir) ? ` — ${cam.dir}` : '';
  const subject = `Cámaras · ID ${id}: ${title}`;
  const html = `
    <div style="font-family:Segoe UI,Arial,sans-serif;max-width:560px">
      <h2 style="margin:0 0 6px">${title}</h2>
      <p style="color:#555;margin:0 0 18px">Portal ISP · Proyecto Cámaras V</p>
      <table style="border-collapse:collapse;font-size:14px">
        <tr><td style="color:#666;padding:4px 12px 4px 0">Punto</td><td><b>ID ${id}</b>${dir}</td></tr>
        ${isAuto ? `<tr><td style="color:#666;padding:4px 12px 4px 0">Motivo</td><td>Automático por <b>${reason}</b></td></tr>` : ''}
        <tr><td style="color:#666;padding:4px 12px 4px 0">Estado anterior</td><td>${autoGab ? (autoGab.prev || '—') : (prev || '—')}</td></tr>
        <tr><td style="color:#666;padding:4px 12px 4px 0">Estado nuevo</td><td><b>${autoNext}</b></td></tr>
        <tr><td style="color:#666;padding:4px 12px 4px 0">Cambiado por</td><td>${by}</td></tr>
        <tr><td style="color:#666;padding:4px 12px 4px 0">Cuando</td><td>${new Date().toLocaleString('es-AR')}</td></tr>
      </table>
      <p style="margin-top:22px"><a href="${DASHBOARD_URL}/isp" style="background:#4d8ef0;color:#fff;text-decoration:none;padding:9px 16px;border-radius:6px;font-size:13px">Abrir Portal ISP</a></p>
      <p style="color:#999;font-size:11px;margin-top:24px">Aviso automático — no responder a este correo.</p>
    </div>`;
  try {
    await mailer.sendMail({ from: SMTP_FROM, to: NOTIFY_TO.join(','), subject, html });
    console.log('[mail-gab] enviado a', NOTIFY_TO.length, 'destinatarios');
  } catch (e) {
    console.log('[mail-gab] error al enviar:', e.message);
  }
}

// Notificación con foto adjunta subida por el técnico.
async function notifyFotoUpload({ id, by, cam, filename, filePath, size, caption }) {
  console.log('[notify-foto] ID', id, 'archivo', filename, '(', size, 'bytes) por', by);
  const mailer = getMailer();
  if (!mailer || NOTIFY_TO.length === 0) return;
  const dir = (cam && cam.dir) ? ` — ${cam.dir}` : '';
  const subject = `Cámaras · ID ${id}: nueva foto del técnico`;
  const html = `
    <div style="font-family:Segoe UI,Arial,sans-serif;max-width:560px">
      <h2 style="margin:0 0 6px">Nueva foto subida</h2>
      <p style="color:#555;margin:0 0 18px">Portal ISP · Proyecto Cámaras V</p>
      <table style="border-collapse:collapse;font-size:14px">
        <tr><td style="color:#666;padding:4px 12px 4px 0">Punto</td><td><b>ID ${id}</b>${dir}</td></tr>
        <tr><td style="color:#666;padding:4px 12px 4px 0">Subida por</td><td>${by}</td></tr>
        <tr><td style="color:#666;padding:4px 12px 4px 0">Cuando</td><td>${new Date().toLocaleString('es-AR')}</td></tr>
        ${caption ? `<tr><td style="color:#666;padding:4px 12px 4px 0">Nota</td><td>${caption.replace(/</g,'&lt;')}</td></tr>` : ''}
      </table>
      <p style="margin-top:22px"><a href="${DASHBOARD_URL}/isp" style="background:#4d8ef0;color:#fff;text-decoration:none;padding:9px 16px;border-radius:6px;font-size:13px">Abrir Portal ISP</a></p>
      <p style="color:#999;font-size:11px;margin-top:24px">La foto se adjunta en este correo como evidencia.</p>
    </div>`;
  try {
    await mailer.sendMail({
      from: SMTP_FROM, to: NOTIFY_TO.join(','), subject, html,
      attachments: [{ filename, path: filePath }],
    });
    console.log('[mail-foto] enviado a', NOTIFY_TO.length, 'destinatarios');
  } catch (e) {
    console.log('[mail-foto] error al enviar:', e.message);
  }
}

// Envía UN email con todos los cambios acumulados de un punto desde la última
// notificación. Se dispara al clickear el botón "CAMBIO DE ESTADO" del portal.
async function notifyChangesSummary({ id, cam, by, entries }) {
  const mailer = getMailer();
  if (!mailer || NOTIFY_TO.length === 0) return;
  if (!entries || !entries.length) return;
  const FIELD_LABEL = {
    estadoConect:     'Instalación de cámara',
    motivoSinServicio: 'Motivo (Instalación)',
    conect:            'Conectividad ISP',
    motivoConect:      'Motivo (Conectividad)',
    gabineteEstado:    'Gabinete',
    cooler:            'Cooler',
    gabineteEnergizado:'Energizado',
    numServicio:       'N° de servicio',
    coords:            'Ubicación',
    cantidadMB:        'Cantidad de MB',
    idDispositivo:     'ID Dispositivo',
    qaEstado:          'QA',
    qaMotivo:          'QA Motivo',
    observacion:       'Observación',
    foto:              'Foto',
  };
  const VAL_LABEL = {
    con: 'Con servicio', sin: 'Sin servicio', si: 'SÍ', no: 'NO', vandalizado: 'Vandalizado',
    en_servicio: 'En servicio', onu_alarmada: 'ONU alarmada', fibra_cortada: 'Fibra cortada',
    sin_energia: 'Sin energía', con_ups: 'Instalada con UPS', falla_enrutamiento: 'Falla de enrutamiento',
  };
  const fmt = (v) => (v === null || v === undefined || v === '') ? '—' : (VAL_LABEL[v] || String(v));
  // Cadena de reparación aplicada:
  //   postes / gabineteEstado / gabineteEnergizado → FIBERCO
  //   motivoSinServicio | qaMotivo | motivoConect:
  //     'vandalizado' | 'sin_energia' → FIBERCO
  //     'onu_alarmada' | 'falla_enrutamiento' → ISP del punto
  //     'fibra_cortada' → FIBERCO o ISP
  const ispDelPunto = cam && cam.isp ? String(cam.isp).trim().toUpperCase() : 'ISP';
  const responsableEmail = (field, next) => {
    if (['postes','gabineteEstado','gabineteEnergizado'].includes(field)) return ['FIBERCO'];
    if (['motivoSinServicio','qaMotivo','motivoConect'].includes(field)) {
      const k = String(next || '');
      if (k === 'sin_energia' || k === 'con_ups' || k === 'vandalizado') return ['FIBERCO'];
      if (k === 'onu_alarmada' || k === 'falla_enrutamiento') return [ispDelPunto];
      if (k === 'fibra_cortada') return ['FIBERCO', ispDelPunto];
    }
    return [];
  };
  const rowsHtml = entries.map(e => {
    const when = new Date(e.ts).toLocaleString('es-AR');
    const fLabel = FIELD_LABEL[e.field] || e.field;
    // Muestra especial para observación (append-only): sin prev → next.
    let cambioHtml;
    if (e.field === 'observacion') {
      const txt = fmt(e.next);
      cambioHtml = `<b>${fLabel}:</b> "${txt}"`;
    } else if (e.field === 'foto') {
      cambioHtml = `<b>${fLabel}:</b> ${fmt(e.next)}`;
    } else {
      cambioHtml = `<b>${fLabel}:</b> ${fmt(e.prev)} → <b>${fmt(e.next)}</b>`;
    }
    // Columna Repara
    const arr = responsableEmail(e.field, e.next);
    const isTareaFisica = ['postes','gabineteEstado','gabineteEnergizado'].includes(e.field);
    const isMotivoProblema = ['motivoSinServicio','qaMotivo','motivoConect'].includes(e.field)
      && e.next && e.next !== '' && e.next !== 'en_servicio';
    let reparaCell = '<span style="color:#aaa">—</span>';
    if ((isTareaFisica || isMotivoProblema) && arr.length) {
      const parts = arr.map(r => {
        const c = r === 'FIBERCO' ? '#7c5fe6' : '#0891b2';
        return `<b style="color:${c}">${r}</b>`;
      });
      reparaCell = parts.join(' <span style="color:#888">o</span> ');
    }
    return `<tr>
      <td style="padding:6px 10px;font-size:11px;color:#888;white-space:nowrap;border-bottom:1px solid #f0f0f4">${when}</td>
      <td style="padding:6px 10px;font-size:12px;border-bottom:1px solid #f0f0f4">${cambioHtml}</td>
      <td style="padding:6px 10px;font-size:11px;border-bottom:1px solid #f0f0f4">${reparaCell}</td>
      <td style="padding:6px 10px;font-size:11px;color:#666;border-bottom:1px solid #f0f0f4">por ${e.by || '—'}</td>
    </tr>`;
  }).join('');
  const camInfo = cam ? [cam.dir, cam.barrio, cam.loc].filter(Boolean).join(' · ') : '';
  const subject = `Cámaras · ID ${id}: ${entries.length} cambio${entries.length===1?'':'s'} — notificado por ${by}`;
  const html = `
    <div style="font-family:Segoe UI,Arial,sans-serif;color:#222;max-width:680px">
      <h2 style="margin:0 0 4px">Cambios en el punto #${id}</h2>
      <p style="color:#555;margin:0 0 6px">Portal Control de avance · Proyecto Cámaras V</p>
      ${camInfo ? `<div style="color:#666;font-size:13px;margin:0 0 16px">${camInfo}</div>` : ''}
      <table style="width:100%;border-collapse:collapse;border:1px solid #e5e5ec;border-radius:6px;overflow:hidden">
        <thead style="background:#f7f7fa">
          <tr>
            <th style="padding:8px 10px;text-align:left;font-size:10px;color:#555;text-transform:uppercase;letter-spacing:.04em">Cuándo</th>
            <th style="padding:8px 10px;text-align:left;font-size:10px;color:#555;text-transform:uppercase;letter-spacing:.04em">Cambio</th>
            <th style="padding:8px 10px;text-align:left;font-size:10px;color:#555;text-transform:uppercase;letter-spacing:.04em">Repara</th>
            <th style="padding:8px 10px;text-align:left;font-size:10px;color:#555;text-transform:uppercase;letter-spacing:.04em">Usuario</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
      <p style="margin-top:22px"><a href="${DASHBOARD_URL}/isp" style="background:#4d8ef0;color:#fff;text-decoration:none;padding:9px 16px;border-radius:6px;font-size:13px;font-weight:600">Abrir Portal Control de avance</a></p>
      <div style="background:#f7f7fa;border:1px solid #e5e5ec;border-radius:6px;padding:12px 14px;margin-top:22px;font-size:11.5px;color:#555;line-height:1.55">
        <b style="color:#333">Cadena de reparación</b><br>
        · <b style="color:#7c5fe6">FIBERCO</b> se encarga de: postes, gabinete, energizado, vandalizado y sin energía.<br>
        · <b style="color:#0891b2">ISP asignado al punto</b> se encarga de: ONU alarmada y falla de enrutamiento.<br>
        · <b style="color:#7c5fe6">FIBERCO</b> <span style="color:#888">o</span> <b style="color:#0891b2">ISP asignado</b>: fibra cortada (según de qué lado del gabinete esté el corte).
      </div>
      <p style="color:#999;font-size:11px;margin-top:14px">Este correo consolida los cambios recientes del punto (últimos 15 minutos, uno por campo).</p>
    </div>`;
  // Adjuntar cada foto referenciada en los cambios (field='foto', next=nombre de archivo).
  const attachments = [];
  for (const e of entries) {
    if (e.field !== 'foto' || !e.next) continue;
    const filePath = path.join(PHOTOS_DIR, String(id), String(e.next));
    if (fs.existsSync(filePath)) attachments.push({ filename: String(e.next), path: filePath });
  }
  try {
    await mailer.sendMail({ from: SMTP_FROM, to: NOTIFY_TO.join(','), subject, html, attachments });
    console.log('[mail-batch] enviado a', NOTIFY_TO.length, 'destinatarios ·', entries.length, 'cambios ·', attachments.length, 'fotos · id', id);
  } catch (e) {
    console.log('[mail-batch] error al enviar:', e.message);
  }
}

const STATIC_PUBLIC = {
  '/login':         { file: 'login.html',    type: 'text/html; charset=utf-8' },
  '/manifest.json':          { file: 'manifest.json',          type: 'application/json; charset=utf-8' },
  '/sw.js':                  { file: 'sw.js',                  type: 'application/javascript; charset=utf-8' },
  // Digital Asset Links: permite que la APK (TWA) abra a pantalla completa sin barra de navegador
  '/.well-known/assetlinks.json': { file: 'assetlinks.json',  type: 'application/json; charset=utf-8' },
  '/icon.png':               { file: 'icon.png',               type: 'image/png' },
  '/icon-192.png':           { file: 'icon-192.png',           type: 'image/png' },
  '/icon-192-maskable.png':  { file: 'icon-192-maskable.png',  type: 'image/png' },
  '/icon-512-maskable.png':  { file: 'icon-512-maskable.png',  type: 'image/png' },
};

// Cualquier error dentro de un pedido responde 500 y se registra, pero NUNCA tira abajo el servidor.
const server = http.createServer((req, res) => {
  handle(req, res).catch(e => {
    console.log('[error]', req.method, req.url, '-', (e && e.stack) || e);
    try {
      if (!res.headersSent) { res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' }); res.end('{"error":"Error interno"}'); }
      else res.end();
    } catch (_) {}
  });
});
process.on('uncaughtException', e => console.log('[uncaughtException]', (e && e.stack) || e));
process.on('unhandledRejection', e => console.log('[unhandledRejection]', (e && e.stack) || e));

async function handle(req, res) {
  const url = req.url.split('?')[0];
  const m = req.method;

  // ── Subida de datos (secreto, sin sesión) ──
  // Carga masiva de asignaciones (ISP / Lote / Sin gabinete) desde una planilla.
  // Mismo secreto que /api/upload. Solo acepta esos tres campos, con valores cerrados.
  // Borrar el HISTORIAL (status_log) de todos los ID salvo los indicados en `keep`.
  // No toca los estados actuales ni las fotos. Antes de reescribir deja un respaldo.
  if (m === 'POST' && url === '/api/status/log/purge') {
    if (!UPLOAD_SECRET || req.headers['x-upload-secret'] !== UPLOAD_SECRET) return json(res, 401, { error: 'Unauthorized' });
    try {
      const body = JSON.parse(String(await readBody(req) || '{}'));
      const keep = new Set((Array.isArray(body.keep) ? body.keep : []).map(String));
      if (!fs.existsSync(STATUS_LOG)) return json(res, 200, { ok: true, total: 0, kept: 0, removed: 0 });
      const lines = fs.readFileSync(STATUS_LOG, 'utf8').split('\n').filter(l => l.trim());
      const backup = STATUS_LOG.replace(/\.jsonl$/, '') + '.backup-' + new Date().toISOString().replace(/[:.]/g, '-') + '.jsonl';
      fs.copyFileSync(STATUS_LOG, backup);
      const kept = lines.filter(l => { try { return keep.has(String(JSON.parse(l).id)); } catch { return false; } });
      fs.writeFileSync(STATUS_LOG, kept.length ? kept.join('\n') + '\n' : '');
      console.log('[log-purge] total', lines.length, '· conservados', kept.length, '· respaldo', backup);
      return json(res, 200, { ok: true, total: lines.length, kept: kept.length, removed: lines.length - kept.length, backup: path.basename(backup) });
    } catch (e) { return json(res, 400, { error: String(e) }); }
  }

  // Carga de las cámaras de una ola anterior (reemplaza esa ola completa). Body: { ola, puntos: [...] }
  if (m === 'POST' && url === '/api/fases/upload') {
    if (!UPLOAD_SECRET || req.headers['x-upload-secret'] !== UPLOAD_SECRET) return json(res, 401, { error: 'Unauthorized' });
    try {
      const body = JSON.parse(String(await readBody(req)));
      const ola = String(body.ola || '').trim();
      if (!/^\d{1,2}$/.test(ola)) return json(res, 400, { error: 'ola inválida' });
      const puntos = Array.isArray(body.puntos) ? body.puntos.filter(p => p && typeof p === 'object' && p.id != null) : [];
      let all = {}; try { all = JSON.parse(fs.readFileSync(FASES_FILE, 'utf8')); } catch {}
      if (fs.existsSync(FASES_FILE)) fs.copyFileSync(FASES_FILE, FASES_FILE + '.bak');
      if (!puntos.length) delete all[ola];
      else all[ola] = { cargado: new Date().toISOString(), puntos };
      fs.writeFileSync(FASES_FILE, JSON.stringify(all));
      console.log('[fases] ola', ola, '·', puntos.length, 'puntos');
      return json(res, 200, { ok: true, ola, puntos: puntos.length });
    } catch (e) { return json(res, 400, { error: String(e) }); }
  }

  // Carga de la planilla de entrega de cámaras desde la PC que sincroniza (misma clave que /api/upload)
  if (m === 'POST' && url === '/api/entregas/bulk') {
    if (!UPLOAD_SECRET || req.headers['x-upload-secret'] !== UPLOAD_SECRET) return json(res, 401, { error: 'Unauthorized' });
    const b = await readJson(req);
    return json(res, 200, importarEntregas(b.filas, String(b.by || 'planilla Excel').slice(0, 60)));
  }
  if (m === 'POST' && url === '/api/status/bulk') {
    if (!UPLOAD_SECRET || req.headers['x-upload-secret'] !== UPLOAD_SECRET) return json(res, 401, { error: 'Unauthorized' });
    try {
      const body = JSON.parse(String(await readBody(req)));
      const by = String(body.by || 'carga masiva').slice(0, 60);
      const items = Array.isArray(body.items) ? body.items : [];
      const allowed = {
        isp: ['', 'METROTEL', 'F2H', 'TELVISO', 'BIBOP'],
        lote: ['', 'Lote 1', 'Lote 2', 'Lote 3', 'Lote 4', 'Lote 5', 'Lote 6', 'Lote 7', 'Lote 8', 'Lote 9', 'Lote 10'],
        sinGabinete: ['si', ''],
        // Plan de instalación Fiberco: tipo de trabajo y orden dentro del ISP
        planFiberco: ['', 'gabinete', 'gab_postes'],
        planOrden: ['', ...Array.from({ length: 200 }, (_, i) => String(i + 1))],
        // Punto UPGRADE: el ISP disponible en el lugar mejora un enlace (sin gabinete del plan Fiberco)
        upgrade: ['si', ''],
        // Punto con ISP a reasignar (se quitó el ISP; en el mapa se pinta amarillo)
        reasignar: ['si', ''],
      };
      const all = loadStatuses();
      const now = new Date().toISOString();
      let changed = 0, same = 0; const rejected = [];
      for (const it of items) {
        const id = String((it && it.id) || '').trim();
        const field = String((it && it.field) || '');
        const value = it && it.value != null ? String(it.value) : '';
        const coordsOk = field === 'coords' && coordsValidas(value);
        // gabNum: corrección del N° de gabinete que manda sobre el Excel; '' = quitar.
        const gabNumOk = field === 'gabNum' && /^[0-9]{0,6}$/.test(value);
        if (!/^\d{4}$/.test(id) || !(coordsOk || gabNumOk || (allowed[field] && allowed[field].includes(value)))) { rejected.push({ id, field, value }); continue; }
        const cur = all[id] && all[id][field];
        const prev = cur ? cur.value : null;
        if (cur && prev === value) { same++; continue; }
        all[id] = all[id] || {};
        all[id][field] = { value, by, at: now };
        appendLog({ ts: now, by, id, field, prev, next: value });
        changed++;
      }
      saveStatuses(all);
      return json(res, 200, { ok: true, received: items.length, changed, same, rejected });
    } catch (e) { return json(res, 400, { error: String(e) }); }
  }

  // ── Copia de los planos PDF en el servidor (la sube la PC que sincroniza OneDrive) ──
  if (url.startsWith('/api/pdfs/')) {
    if (!UPLOAD_SECRET || req.headers['x-upload-secret'] !== UPLOAD_SECRET) return json(res, 401, { error: 'Unauthorized' });
    try {
      if (m === 'GET' && url === '/api/pdfs/list') {
        fs.mkdirSync(PDF_DIR, { recursive: true });
        const files = fs.readdirSync(PDF_DIR).filter(f => /\.pdf$/i.test(f)).map(f => ({ name: f, size: fs.statSync(path.join(PDF_DIR, f)).size }));
        return json(res, 200, { files });
      }
      if (m === 'POST' && url === '/api/pdfs/upload') {
        const name = nombrePdfValido(new URLSearchParams(req.url.split('?')[1] || '').get('name'));
        if (!name) return json(res, 400, { error: 'Nombre de archivo inválido' });
        const body = await readBody(req, 60 * 1024 * 1024);
        if (!body.length || body.slice(0, 5).toString('latin1') !== '%PDF-') return json(res, 400, { error: 'No es un PDF' });
        fs.mkdirSync(PDF_DIR, { recursive: true });
        const dest = path.join(PDF_DIR, name);
        fs.writeFileSync(dest + '.tmp', body); fs.renameSync(dest + '.tmp', dest);
        _pdfIdx = null;
        return json(res, 200, { ok: true, name, size: body.length });
      }
      // Borra del servidor los PDF que ya no están en la carpeta (renombrados o eliminados).
      if (m === 'POST' && url === '/api/pdfs/prune') {
        const keep = new Set(((await readJson(req)).keep || []).map(nombrePdfValido).filter(Boolean));
        if (keep.size < 50) return json(res, 400, { error: 'Lista demasiado corta; no se borra nada' });
        const removed = [];
        for (const f of fs.readdirSync(PDF_DIR)) if (/\.pdf$/i.test(f) && !keep.has(f)) { fs.unlinkSync(path.join(PDF_DIR, f)); removed.push(f); }
        _pdfIdx = null;
        return json(res, 200, { ok: true, removed });
      }
    } catch (e) { return json(res, 500, { error: String(e.message || e) }); }
    return json(res, 404, { error: 'No encontrado' });
  }

  if (m === 'POST' && url === '/api/upload') {
    if (!UPLOAD_SECRET || req.headers['x-upload-secret'] !== UPLOAD_SECRET) return json(res, 401, { error: 'Unauthorized' });
    try {
      const body = normalizeUpload(await readBody(req));
      if (!body.length) return json(res, 400, { error: 'El cuerpo esta vacio' });
      fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
      const tmp = DATA_FILE + '.tmp'; fs.writeFileSync(tmp, body); fs.renameSync(tmp, DATA_FILE);
      // Extraer hyperlinks (para el botón "Ver ficha PDF"); fallo silencioso.
      try {
        const links = extractHyperlinks(body);
        fs.writeFileSync(LINKS_FILE + '.tmp', JSON.stringify(links));
        fs.renameSync(LINKS_FILE + '.tmp', LINKS_FILE);
      } catch (_) {}
      return json(res, 200, { ok: true, size: body.length });
    } catch (e) { return json(res, 500, { error: String(e) }); }
  }

  // ── Recursos y login (públicos) ──
  if (m === 'GET' && STATIC_PUBLIC[url]) { const s = STATIC_PUBLIC[url]; return serveFile(res, s.file, s.type); }

  if (m === 'POST' && url === '/api/login') {
    const body = await readJson(req);
    const user = norm(body.user);
    const u = DB.users[user];
    if (!u) return json(res, 401, { error: 'Usuario o contraseña incorrectos' });
    if (u.pending) return json(res, 200, { pending: true });
    if (!checkSecretField(u, 'pass', body.pass || '')) return json(res, 401, { error: 'Usuario o contraseña incorrectos' });
    setSessionCookie(res, user);
    logAcceso(user, 'ingreso', req);
    return json(res, 200, { ok: true, isAdmin: !!u.isAdmin });
  }

  if (m === 'POST' && url === '/api/activate') {
    const body = await readJson(req);
    const user = norm(body.user), code = body.code, newPass = body.newPass;
    const email = String(body.email || '').trim().toLowerCase();
    const u = DB.users[user];
    if (!u || !u.pending) return json(res, 400, { error: 'Esta cuenta no está pendiente de activación' });
    if (!checkSecretField(u, 'code', (code || '').trim())) return json(res, 401, { error: 'Código de activación incorrecto' });
    if (!newPass || String(newPass).length < 6) return json(res, 400, { error: 'La contraseña debe tener al menos 6 caracteres' });
    if (email && (email.length > 120 || !EMAIL_RE.test(email))) return json(res, 400, { error: 'El mail no es válido' });
    setSecretField(u, 'pass', newPass);
    u.pending = false; delete u.codeHash; delete u.codeSalt;
    if (email) u.email = email;
    saveUsers();
    setSessionCookie(res, user);
    logAcceso(user, 'ingreso', req);
    if (email) sendUserMail(email, 'Mail registrado — Cámaras V',
      `<p>Hola <b>${escHtml(user)}</b>:</p><p>Este mail quedó registrado en tu usuario. Lo vamos a usar para avisarte cuando cambie tu contraseña y para mandarte un código si la olvidás.</p>`);
    return json(res, 200, { ok: true });
  }

  // ── Recuperar contraseña: se manda un código de 6 dígitos al mail del usuario (vale 30 min) ──
  if (m === 'POST' && url === '/api/forgot') {
    const user = norm((await readJson(req)).user);
    const u = DB.users[user];
    const generic = { ok: true, msg: 'Si el usuario tiene un mail registrado, le enviamos un código. Revisá tu correo (también el spam).' };
    if (!u || u.pending || !u.email) return json(res, 200, generic);
    if (!getMailer()) return json(res, 503, { error: 'El envío de mails no está configurado. Pedile al administrador que te resetee la clave.' });
    if (u.resetSent && Date.now() - u.resetSent < 60 * 1000) return json(res, 200, generic);
    const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
    setSecretField(u, 'reset', code);
    u.resetExp = Date.now() + 30 * 60 * 1000; u.resetSent = Date.now(); u.resetTries = 0;
    saveUsers();
    sendUserMail(u.email, 'Código para cambiar tu contraseña — Cámaras V',
      `<p>Hola <b>${escHtml(user)}</b>:</p><p>Pediste cambiar tu contraseña. Tu código es:</p>
       <p style="font-size:26px;font-weight:700;letter-spacing:6px;margin:10px 0">${code}</p>
       <p>Vale por 30 minutos. Ingresalo en la pantalla de ingreso, en "¿Olvidaste tu contraseña?".</p>
       <p>Si no lo pediste vos, ignorá este mail: tu contraseña no cambia.</p>`);
    return json(res, 200, generic);
  }
  if (m === 'POST' && url === '/api/reset-password') {
    const body = await readJson(req);
    const user = norm(body.user), code = String(body.code || '').trim(), newPass = body.newPass;
    const u = DB.users[user];
    const bad = { error: 'Código incorrecto o vencido. Pedí uno nuevo.' };
    if (!u || !u.resetHash || !u.resetExp || u.resetExp < Date.now()) return json(res, 400, bad);
    if (!checkSecretField(u, 'reset', code)) {
      u.resetTries = (u.resetTries || 0) + 1;
      if (u.resetTries >= 5) { delete u.resetHash; delete u.resetSalt; delete u.resetExp; }
      saveUsers();
      return json(res, 400, bad);
    }
    if (!newPass || String(newPass).length < 6) return json(res, 400, { error: 'La contraseña debe tener al menos 6 caracteres' });
    setSecretField(u, 'pass', newPass);
    delete u.resetHash; delete u.resetSalt; delete u.resetExp; delete u.resetTries;
    saveUsers();
    setSessionCookie(res, user);
    logAcceso(user, 'ingreso', req);
    avisoCambioClave(user, u);
    return json(res, 200, { ok: true });
  }

  if (m === 'POST' && url === '/api/logout') { clearSessionCookie(res); return json(res, 200, { ok: true }); }

  // ── A partir de acá se requiere sesión ──
  const sess = readSession(req);
  if (sess) marcarUso(sess.username, req);

  if (m === 'POST' && url === '/api/change-password') {
    if (!sess) return json(res, 401, { error: 'No autenticado' });
    const { currentPass, newPass } = await readJson(req);
    const u = DB.users[sess.username];
    if (!u || !checkSecretField(u, 'pass', currentPass || '')) return json(res, 401, { error: 'Contraseña actual incorrecta' });
    if (!newPass || String(newPass).length < 6) return json(res, 400, { error: 'La nueva contraseña debe tener al menos 6 caracteres' });
    setSecretField(u, 'pass', newPass); saveUsers();
    avisoCambioClave(sess.username, u);
    return json(res, 200, { ok: true, mailed: !!(u.email && getMailer()) });
  }

  // Mail propio del usuario (para aviso de cambio de clave y recuperación). '' = quitarlo.
  if (m === 'POST' && url === '/api/account/email') {
    if (!sess) return json(res, 401, { error: 'No autenticado' });
    const email = String((await readJson(req)).email || '').trim().toLowerCase();
    if (email && (email.length > 120 || !EMAIL_RE.test(email))) return json(res, 400, { error: 'El mail no es válido' });
    const u = DB.users[sess.username];
    const prev = u.email || '';
    if (email) u.email = email; else delete u.email;
    saveUsers();
    if (email && email !== prev) sendUserMail(email, 'Mail registrado — Cámaras V',
      `<p>Hola <b>${escHtml(sess.username)}</b>:</p><p>Este mail quedó registrado en tu usuario. Lo vamos a usar para avisarte cuando cambie tu contraseña y para mandarte un código si la olvidás.</p>`);
    if (prev && prev !== email) sendUserMail(prev, 'Cambió el mail de tu usuario — Cámaras V',
      `<p>Hola <b>${escHtml(sess.username)}</b>:</p><p>El mail de tu usuario ${email ? 'se cambió a <b>' + escHtml(maskEmail(email)) + '</b>' : 'fue quitado'} el ${fechaAR()}.</p><p>Si no fuiste vos, avisale al administrador.</p>`);
    return json(res, 200, { ok: true, email, mailOn: !!getMailer() });
  }

  if (url.startsWith('/api/admin/')) {
    if (!sess || !sess.isAdmin) return json(res, 403, { error: 'Solo el administrador' });
    if (m === 'GET' && url === '/api/admin/users') {
      const users = Object.keys(DB.users).sort().map(name => ({ user: name, isAdmin: !!DB.users[name].isAdmin, isTecnico: !!DB.users[name].isTecnico, isp: DB.users[name].isp || '', isQA: !!DB.users[name].isQA, ops: DB.users[name].ops || [], verOrden: veOrden(name), verEntregas: veEntregas(name), email: DB.users[name].email || '', pending: !!DB.users[name].pending, isMain: name === ADMIN_USER }));
      return json(res, 200, { users });
    }
    // Perfil "Técnico de campo": puede cambiar postes, gabinete, energizado, instalación de cámara,
    // fotos, observaciones y enviar "Cambio de estado" en el Control de avance (nada más).
    if (m === 'POST' && url === '/api/admin/set-tecnico') {
      const body = await readJson(req);
      const name = norm(body.user);
      const u = DB.users[name];
      if (!u) return json(res, 404, { error: 'No existe' });
      u.isTecnico = !!body.isTecnico;
      saveUsers();
      return json(res, 200, { ok: true, user: name, isTecnico: u.isTecnico });
    }
    // Usuario de ISP: '' = ve todo; 'BIBOP' | 'F2H' | 'TELVISO' | 'METROTEL' = solo sus puntos.
    if (m === 'POST' && url === '/api/admin/set-isp') {
      const body = await readJson(req);
      const name = norm(body.user);
      const u = DB.users[name];
      if (!u) return json(res, 404, { error: 'No existe' });
      if (name === ADMIN_USER) return json(res, 400, { error: 'El admin principal no se puede limitar a un ISP' });
      const isp = String(body.isp || '').trim().toUpperCase();
      if (isp && !ISP_LIST.includes(isp)) return json(res, 400, { error: 'ISP inválido' });
      if (isp) u.isp = isp; else delete u.isp;
      saveUsers();
      return json(res, 200, { ok: true, user: name, isp });
    }
    // Auditor QA global: ve todo y carga QA, observaciones y fotos en cualquier punto.
    if (m === 'POST' && url === '/api/admin/set-qa') {
      const body = await readJson(req);
      const name = norm(body.user);
      const u = DB.users[name];
      if (!u) return json(res, 404, { error: 'No existe' });
      if (body.isQA) u.isQA = true; else delete u.isQA;
      saveUsers();
      return json(res, 200, { ok: true, user: name, isQA: !!u.isQA });
    }
    // Ver (sin editar) el mapa "Orden de gabinetes LOTE 2".
    if (m === 'POST' && url === '/api/admin/set-ver-orden') {
      const body = await readJson(req);
      const name = norm(body.user);
      const u = DB.users[name];
      if (!u) return json(res, 404, { error: 'No existe' });
      u.verOrden = !!body.verOrden;
      saveUsers();
      return json(res, 200, { ok: true, user: name, verOrden: u.verOrden });
    }
    // Ver y completar la solapa "Entrega de cámaras".
    if (m === 'POST' && url === '/api/admin/set-ver-entregas') {
      const body = await readJson(req);
      const name = norm(body.user);
      const u = DB.users[name];
      if (!u) return json(res, 404, { error: 'No existe' });
      u.verEntregas = !!body.verEntregas;
      saveUsers();
      return json(res, 200, { ok: true, user: name, verEntregas: u.verEntregas });
    }
    // ISP donde opera un usuario que ve todo (ej.: auditor que además opera Telviso y Metrotel).
    if (m === 'POST' && url === '/api/admin/set-ops') {
      const body = await readJson(req);
      const name = norm(body.user);
      const u = DB.users[name];
      if (!u) return json(res, 404, { error: 'No existe' });
      const ops = (Array.isArray(body.ops) ? body.ops : []).map(s => String(s).trim().toUpperCase()).filter(i => ISP_LIST.includes(i));
      if (ops.length) u.ops = [...new Set(ops)]; else delete u.ops;
      saveUsers();
      return json(res, 200, { ok: true, user: name, ops: u.ops || [] });
    }
    if (m === 'POST' && url === '/api/admin/set-admin') {
      const body = await readJson(req);
      const name = norm(body.user);
      if (name === ADMIN_USER) return json(res, 400, { error: 'El admin principal no se puede modificar' });
      const u = DB.users[name];
      if (!u) return json(res, 404, { error: 'No existe' });
      u.isAdmin = !!body.isAdmin;
      saveUsers();
      return json(res, 200, { ok: true, user: name, isAdmin: u.isAdmin });
    }
    if (m === 'POST' && url === '/api/admin/create') {
      const name = norm((await readJson(req)).user);
      if (!/^[a-z0-9._-]{2,32}$/.test(name)) return json(res, 400, { error: 'Nombre inválido (2-32, letras/números/. _ -)' });
      if (DB.users[name]) return json(res, 409, { error: 'Ese usuario ya existe' });
      const code = crypto.randomBytes(4).toString('hex');
      const u = { isAdmin: false, pending: true }; setSecretField(u, 'code', code);
      DB.users[name] = u; saveUsers();
      return json(res, 200, { ok: true, user: name, code });
    }
    if (m === 'POST' && url === '/api/admin/reset') {
      const name = norm((await readJson(req)).user);
      const u = DB.users[name];
      if (!u) return json(res, 404, { error: 'No existe' });
      const code = crypto.randomBytes(4).toString('hex');
      u.pending = true; delete u.passHash; delete u.passSalt; setSecretField(u, 'code', code);
      saveUsers();
      return json(res, 200, { ok: true, user: name, code });
    }
    if (m === 'POST' && url === '/api/admin/delete') {
      const name = norm((await readJson(req)).user);
      if (name === ADMIN_USER) return json(res, 400, { error: 'No se puede borrar el admin' });
      if (!DB.users[name]) return json(res, 404, { error: 'No existe' });
      delete DB.users[name]; saveUsers();
      return json(res, 200, { ok: true });
    }
    // Accesos y actividad por usuario: quién entró y si trabajó (cambios, fotos, chat) o solo miró.
    if (m === 'GET' && url === '/api/admin/accesos') {
      const q = new URLSearchParams((req.url.split('?')[1]) || '');
      const dias = Math.max(0, Math.min(3650, parseInt(q.get('dias') || '7', 10) || 0)); // 0 = todo
      const dia = ts => new Date(Date.parse(ts) - 3 * 3600 * 1000).toISOString().slice(0, 10); // hora AR
      const desde = dias ? dia(new Date(Date.now() - (dias - 1) * 86400000).toISOString()) : '';
      const dentro = ts => ts && !isNaN(Date.parse(ts)) && (!desde || dia(ts) >= desde);
      const U = {};
      const fila = name => U[name] || (U[name] = { user: name, ingresos: 0, visitas: 0, cambios: 0, fotos: 0, mensajes: 0,
        puntos: new Set(), ultimoAcceso: '', ultimoTrabajo: '', ip: '', nav: '', dias: {} });
      const diaDe = (f, ts) => f.dias[dia(ts)] || (f.dias[dia(ts)] = { fecha: dia(ts), accesos: 0, cambios: 0, fotos: 0, mensajes: 0, desde: ts, hasta: ts });
      const toca = (d, ts) => { if (ts < d.desde) d.desde = ts; if (ts > d.hasta) d.hasta = ts; };
      const leer = f => { try { return fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean); } catch { return []; } };
      for (const e of leer(ACCESS_LOG)) {
        if (!DB.users[e.user] || !dentro(e.ts)) continue;
        const f = fila(e.user);
        if (e.tipo === 'ingreso') f.ingresos++; else f.visitas++;
        if (e.ts > f.ultimoAcceso) { f.ultimoAcceso = e.ts; f.ip = e.ip || ''; f.nav = e.nav || ''; }
        const d = diaDe(f, e.ts); d.accesos++; toca(d, e.ts);
      }
      const trabajo = (name, ts, tipo, id) => {
        const f = fila(name);
        f[tipo]++; if (id) f.puntos.add(String(id));
        if (ts > f.ultimoTrabajo) f.ultimoTrabajo = ts;
        const d = diaDe(f, ts); d[tipo]++; toca(d, ts);
      };
      for (const e of leer(STATUS_LOG)) {
        if (!DB.users[e.by] || !dentro(e.ts)) continue;
        trabajo(e.by, e.ts, e.field === 'foto' || e.field === 'fotoBorrada' ? 'fotos' : 'cambios', e.id);
      }
      for (const c of Object.values(CHAT.convs || {})) for (const msg of (c.mensajes || [])) {
        if (msg.sys || !DB.users[msg.by] || !dentro(msg.at)) continue;
        trabajo(msg.by, msg.at, 'mensajes', c.camId);
      }
      const perfil = name => rolDe(name);
      const users = Object.keys(DB.users).sort().map(name => {
        const f = fila(name);
        const trabajos = f.cambios + f.fotos + f.mensajes;
        const accesos = f.ingresos + f.visitas;
        return { user: name, perfil: perfil(name), pendiente: !!DB.users[name].pending,
          resultado: trabajos ? 'trabajo' : (accesos ? 'miro' : 'no_entro'),
          ingresos: f.ingresos, visitas: f.visitas, cambios: f.cambios, fotos: f.fotos, mensajes: f.mensajes,
          puntos: f.puntos.size, ultimoAcceso: f.ultimoAcceso, ultimoTrabajo: f.ultimoTrabajo, ip: f.ip, nav: f.nav,
          dias: Object.values(f.dias).sort((a, b) => b.fecha.localeCompare(a.fecha)) };
      });
      let registroDesde = ''; try { const l = fs.readFileSync(ACCESS_LOG, 'utf8').split('\n', 1)[0]; registroDesde = JSON.parse(l).ts; } catch {}
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end(JSON.stringify({ dias, desde, registroDesde, users }));
    }
    // Vaciar todos los datos operativos del portal Control de avance:
    // statuses.json, status_log.jsonl, photos/{id}/*. NO toca usuarios ni el Excel.
    if (m === 'POST' && url === '/api/admin/wipe-portal') {
      const removed = { statuses: false, log: false, photos: 0 };
      try {
        if (fs.existsSync(STATUS_FILE)) { fs.unlinkSync(STATUS_FILE); removed.statuses = true; }
        if (fs.existsSync(STATUS_LOG))  { fs.unlinkSync(STATUS_LOG);  removed.log = true; }
        if (fs.existsSync(PHOTOS_DIR)) {
          const rmrf = (dir) => {
            for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
              const p = path.join(dir, entry.name);
              if (entry.isDirectory()) { rmrf(p); fs.rmdirSync(p); }
              else { fs.unlinkSync(p); removed.photos++; }
            }
          };
          rmrf(PHOTOS_DIR);
        }
        console.log('[wipe-portal] por', sess.username, '·', JSON.stringify(removed));
        return json(res, 200, { ok: true, removed });
      } catch (e) {
        console.log('[wipe-portal] error:', e.message);
        return json(res, 500, { error: e.message });
      }
    }
    return json(res, 404, { error: 'No encontrado' });
  }

  // Sin sesión: navegación → login; API → 401
  if (!sess) {
    if (url.startsWith('/api/')) return json(res, 401, { error: 'No autenticado' });
    return redirect(res, '/login');
  }

  if (m === 'GET' && url === '/api/me') return json(res, 200, { user: sess.username, isAdmin: sess.isAdmin, isTecnico: sess.isTecnico, isp: sess.isp, isQA: sess.isQA, ops: sess.ops, verOrden: veOrden(sess.username), verEntregas: veEntregas(sess.username), email: (DB.users[sess.username] || {}).email || '', mailOn: !!SMTP_HOST });
  // IDs visibles para un usuario de ISP (null = sin restricción). Se calcula una vez por request.
  let _scope;
  const scope = () => (_scope !== undefined ? _scope : (_scope = sess.isp ? idsForIsp(sess.isp) : null));
  // Consulta de cámaras de olas anteriores. Un usuario de ISP solo recibe los puntos de su ISP.
  if (m === 'GET' && url === '/api/fases') {
    let all = {}; try { all = JSON.parse(fs.readFileSync(FASES_FILE, 'utf8')); } catch {}
    const out = {};
    for (const ola of Object.keys(all)) {
      const o = all[ola] || {}, pts = Array.isArray(o.puntos) ? o.puntos : [];
      out[ola] = { cargado: o.cargado, puntos: sess.isp ? pts.filter(p => String(p.isp || '').toUpperCase() === sess.isp) : pts };
    }
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    return res.end(JSON.stringify(out));
  }
  // ── Chat: conversaciones entre ISP, técnicos y municipio. Ve una conversación quien es miembro
  // (el admin ve todas). Cualquier miembro puede invitar a otros usuarios.
  if (url === '/api/chat' || url.startsWith('/api/chat/')) {
    const esMiembro = c => c.miembros.includes(sess.username);
    const puedeVer = c => esMiembro(c) || sess.isAdmin;
    const existe = n => !!DB.users[n];
    if (m === 'GET' && url === '/api/chat/users') {
      return json(res, 200, Object.keys(DB.users).filter(n => n !== sess.username).sort().map(n => ({ user: n, rol: rolDe(n) })));
    }
    if (m === 'GET' && url === '/api/chat') {
      const out = Object.values(CHAT.convs).filter(puedeVer).map(c => {
        const last = c.mensajes[c.mensajes.length - 1], leido = (c.leido || {})[sess.username] || 0;
        return { id: c.id, titulo: c.titulo, camId: c.camId || '', creador: c.creador, miembro: esMiembro(c),
          miembros: c.miembros.map(n => ({ user: n, rol: rolDe(n) })),
          ultimo: last ? { by: last.by, text: String(last.text).slice(0, 140), sys: !!last.sys } : null,
          actualizado: last ? last.at : c.creado,
          noLeidos: esMiembro(c) ? c.mensajes.filter(x => x.n > leido && x.by !== sess.username && !x.sys).length : 0 };
      }).sort((a, b) => String(b.actualizado).localeCompare(String(a.actualizado)));
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end(JSON.stringify(out));
    }
    if (m === 'POST' && url === '/api/chat') {
      const b = await readJson(req);
      const titulo = String(b.titulo || '').trim().slice(0, 120);
      if (!titulo) return json(res, 400, { error: 'Poné un título para la conversación' });
      const camId = String(b.camId || '').trim().slice(0, 20);
      const inv = [...new Set((Array.isArray(b.miembros) ? b.miembros : []).map(norm))].filter(n => existe(n) && n !== sess.username);
      const id = 'c' + (++CHAT.seq);
      const at = new Date().toISOString();
      const c = { id, titulo, camId, creador: sess.username, creado: at, miembros: [sess.username, ...inv], mensajes: [], leido: {} };
      c.mensajes.push({ n: 1, by: sess.username, at, sys: true, text: `${sess.username} creó la conversación` + (inv.length ? ` e invitó a ${inv.join(', ')}` : '') });
      c.leido[sess.username] = 1;
      CHAT.convs[id] = c; saveChat();
      return json(res, 200, { ok: true, id });
    }
    const mm = url.match(/^\/api\/chat\/(c\d+)(?:\/(msg|invite|leave))?$/);
    const c = mm && CHAT.convs[mm[1]];
    if (!c || !puedeVer(c)) return json(res, 404, { error: 'Conversación no encontrada' });
    const sysMsg = text => c.mensajes.push({ n: (c.mensajes.length ? c.mensajes[c.mensajes.length - 1].n : 0) + 1, by: sess.username, at: new Date().toISOString(), sys: true, text });
    if (m === 'GET' && !mm[2]) {
      const after = parseInt(new URL(req.url, 'http://x').searchParams.get('after') || '0', 10) || 0;
      const last = c.mensajes.length ? c.mensajes[c.mensajes.length - 1].n : 0;
      if (esMiembro(c) && ((c.leido || {})[sess.username] || 0) < last) { (c.leido = c.leido || {})[sess.username] = last; saveChat(); }
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end(JSON.stringify({ id: c.id, titulo: c.titulo, camId: c.camId || '', creador: c.creador, miembro: esMiembro(c),
        miembros: c.miembros.map(n => ({ user: n, rol: rolDe(n) })), mensajes: c.mensajes.filter(x => x.n > after) }));
    }
    if (m === 'POST' && mm[2] === 'msg') {
      const b = await readJson(req);
      const text = String(b.text || '').trim().slice(0, 4000);
      if (!text) return json(res, 400, { error: 'Mensaje vacío' });
      // Si el admin escribe en una conversación ajena, queda sumado como miembro
      if (!esMiembro(c)) { c.miembros.push(sess.username); sysMsg(`${sess.username} se sumó a la conversación`); }
      const n = c.mensajes[c.mensajes.length - 1].n + 1;
      c.mensajes.push({ n, by: sess.username, at: new Date().toISOString(), text });
      (c.leido = c.leido || {})[sess.username] = n;
      saveChat();
      return json(res, 200, { ok: true, n });
    }
    if (m === 'POST' && mm[2] === 'invite') {
      if (!esMiembro(c) && !sess.isAdmin) return json(res, 403, { error: 'Solo los miembros pueden invitar' });
      const b = await readJson(req);
      const inv = [...new Set((Array.isArray(b.users) ? b.users : []).map(norm))].filter(n => existe(n) && !c.miembros.includes(n));
      if (!inv.length) return json(res, 400, { error: 'Elegí al menos un usuario que no esté en la conversación' });
      c.miembros.push(...inv);
      sysMsg(`${sess.username} invitó a ${inv.join(', ')}`);
      saveChat();
      return json(res, 200, { ok: true });
    }
    if (m === 'POST' && mm[2] === 'leave') {
      if (!esMiembro(c)) return json(res, 400, { error: 'No sos miembro de esta conversación' });
      c.miembros = c.miembros.filter(n => n !== sess.username);
      sysMsg(`${sess.username} salió de la conversación`);
      saveChat();
      return json(res, 200, { ok: true });
    }
    return json(res, 404, { error: 'No encontrado' });
  }
  // ── Entrega de cámaras: la ven y completan Técnica y los admin. Borrar una fila: solo admin.
  if (url === '/api/entregas' || url.startsWith('/api/entregas/')) {
    if (!veEntregas(sess.username)) return json(res, 403, { error: 'No tenés habilitada la Entrega de cámaras' });
    if (m === 'GET' && url === '/api/entregas') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end(JSON.stringify({ filas: ENTREGAS.filas }));
    }
    if (m !== 'POST') return json(res, 404, { error: 'No encontrado' });
    const b = await readJson(req);
    const by = sess.username, at = new Date().toISOString();
    if (url === '/api/entregas') {               // alta (sin n) o cambio de campos (con n)
      const { campos, error } = limpiarEntrega(b.campos);
      if (error) return json(res, 400, { error });
      if (!Object.keys(campos).length) return json(res, 400, { error: 'No hay nada para guardar' });
      const n = b.n == null ? 0 : Number(b.n);
      let fila = n ? ENTREGAS.filas.find(f => f.n === n) : null;
      if (n && !fila) return json(res, 404, { error: 'Esa fila ya no existe' });
      const rep = entregaRepetida(campos, n);
      if (rep) return json(res, 409, { error: rep });
      const prev = {};
      if (fila) for (const k of Object.keys(campos)) prev[k] = fila[k] || '';
      else {
        if (!Object.values(campos).some(Boolean)) return json(res, 400, { error: 'La fila está vacía' });
        fila = { n: ++ENTREGAS.seq }; ENTREGAS.filas.push(fila);
      }
      Object.assign(fila, campos, { by, at });
      saveEntregas();
      logEntrega({ by, accion: n ? 'cambio' : 'alta', n: fila.n, prev, next: campos });
      return json(res, 200, { ok: true, fila });
    }
    if (url === '/api/entregas/importar') return json(res, 200, importarEntregas(b.filas, by));
    if (url === '/api/entregas/borrar') {
      if (!sess.isAdmin) return json(res, 403, { error: 'Solo un administrador puede borrar una fila' });
      const i = ENTREGAS.filas.findIndex(f => f.n === Number(b.n));
      if (i < 0) return json(res, 404, { error: 'Esa fila ya no existe' });
      const [fila] = ENTREGAS.filas.splice(i, 1);
      saveEntregas();
      logEntrega({ by, accion: 'borrada', n: fila.n, prev: fila, next: null });
      return json(res, 200, { ok: true });
    }
    return json(res, 404, { error: 'No encontrado' });
  }
  if (m === 'GET' && url === '/cuenta') return serveFile(res, 'cuenta.html', 'text/html; charset=utf-8');
  if (m === 'GET' && url === '/admin') { if (!sess.isAdmin) return redirect(res, '/'); return serveFile(res, 'admin.html', 'text/html; charset=utf-8'); }
  if (m === 'GET' && (url === '/isp' || url === '/isp.html')) return serveFile(res, 'isp.html', 'text/html; charset=utf-8');

  // Estados persistentes (compartidos): quién marcó, cuándo
  if (m === 'GET' && url === '/api/status') {
    const all = loadStatuses();
    return json(res, 200, scope() ? maskStatusesForIsp(pickIds(all, scope())) : all);
  }
  // Control de avance: los admin modifican todo. Los "técnicos de campo" solo postes, gabinete,
  // energizado, instalación de cámara (+ su motivo), observaciones, fotos y "Cambio de estado".
  // Volver a PENDIENTE ('' ) sigue siendo solo de admin (salvo limpiar el motivo de sin servicio).
  if (m === 'POST' && (url === '/api/status' || url === '/api/status/notify' || url === '/api/photo') && !sess.isAdmin) {
    // Usuarios de ISP: postes, gabinete, energizado, conectividad ISP (+ motivo), N° de servicio,
    // observaciones, fotos y "Cambio de estado" — solo en los puntos de su ISP (se valida más abajo).
    const ISP_FIELDS = ['postes', 'gabineteEstado', 'cooler', 'gabineteEnergizado', 'conect', 'motivoConect', 'numServicio', 'observacion'];
    const TEC_FIELDS = ['postes', 'gabineteEstado', 'cooler', 'gabineteEnergizado', 'estadoConect', 'motivoSinServicio', 'observacion'];
    const QA_FIELDS = ['qaEstado', 'qaMotivo', 'observacion'];
    if (!sess.isTecnico && !sess.isp && !sess.isQA && !sess.ops.length) return json(res, 403, { error: 'Solo un administrador puede modificar el Control de avance' });
    if (url === '/api/status') {
      let peek = {};
      try { peek = JSON.parse((await readBody(req)).toString('utf8') || '{}'); } catch {}
      req._jsonBody = peek;
      const f = String(peek.field || ''), v = peek.value == null ? '' : String(peek.value).trim();
      // ¿El punto es de un ISP donde el usuario opera?
      const pid = String(peek.id || '').trim();
      const opera = sess.ops.some(i => idsForIsp(i).has(pid));
      const allowed = new Set([...(sess.isTecnico ? TEC_FIELDS : []), ...(opera ? ISP_FIELDS : []), ...(sess.isQA ? QA_FIELDS : [])]);
      // Orden propuesto de instalación de gabinetes: solo F2H y Bibop, en sus puntos del Lote 2.
      if (f === 'ordenIsp') {
        const ispDelPunto = sess.ops.find(i => idsForIsp(i).has(pid));
        const stP = loadStatuses()[pid] || {};
        const loteP = stP.lote && stP.lote.value ? String(stP.lote.value) : '';
        if (!ispDelPunto || !ORDEN_ISPS.includes(ispDelPunto)) return json(res, 403, { error: 'Solo F2H y Bibop pueden cargar el orden, en sus propios puntos' });
        if (loteP !== ORDEN_LOTE) return json(res, 403, { error: 'El orden solo se carga en los puntos del ' + ORDEN_LOTE });
        allowed.add('ordenIsp');
      }
      // Campos que se pueden dejar vacíos (borrar texto / limpiar motivo); el resto vacío = PENDIENTE (solo admin).
      const canEmpty = new Set(['motivoSinServicio', 'ordenIsp', ...(opera ? ['motivoConect', 'numServicio', 'observacion'] : []), ...(sess.isQA ? ['qaMotivo', 'observacion'] : [])]);
      if (!allowed.has(f)) return json(res, 403, { error: (!opera && ISP_FIELDS.includes(f) && sess.ops.length) ? 'Ese punto no es de un ISP en el que operes' : 'Tu perfil no puede modificar ese dato' });
      if (v === '' && !canEmpty.has(f)) return json(res, 403, { error: 'Solo un administrador puede volver a PENDIENTE' });
    }
  }

  if (m === 'POST' && url === '/api/status') {
    const body = await readJson(req);
    const id = String(body.id || '').trim();
    const field = String(body.field || '').trim();
    const value = body.value == null ? '' : String(body.value).trim();
    if (!id || !field) return json(res, 400, { error: 'faltan id o field' });
    if (scope() && !scope().has(id)) return json(res, 403, { error: 'Ese punto no pertenece a tu ISP' });
    // Campos permitidos: cerrados (lista de valores) o libres (texto acotado)
    const closed = {
      estadoConect: ['con', 'sin', ''],
      // Motivo cuando estadoConect = 'sin'. '' = limpiar (cuando vuelve a 'con').
      motivoSinServicio: ['onu_alarmada', 'fibra_cortada', 'sin_energia', 'vandalizado', 'falla_enrutamiento', ''],
      // Conectividad instalada (antes era localStorage; ahora compartido en server)
      conect: ['si', 'no', ''],
      // Motivo asociado a la Conectividad ISP. Algunos valores solo aparecen
      // por regla auto (onu_alarmada, fibra_cortada — vienen de "Instalación
      // de cámara"): no se ofrecen como opción del técnico en Conectividad ISP.
      motivoConect: ['en_servicio', 'con_ups', 'sin_energia', 'vandalizado', 'onu_alarmada', 'fibra_cortada', 'falla_enrutamiento', ''],
      // ¿El gabinete tiene cooler? Algunos se instalan sin cooler.
      cooler: ['si', 'no', ''],
      // Gabinete energizado (independiente del gabinete instalado)
      gabineteEnergizado: ['si', 'no', ''],
      // Estado del gabinete físico (compartido/persistente). 'vandalizado' se
      // usa cuando el motivo de "Sin servicio" es vandalismo.
      gabineteEstado: ['si', 'no', 'vandalizado', ''],
      // QA: validación independiente del ISP. Mismas opciones que "Instalación
      // de cámara"; dispara los mismos efectos automáticos sobre gabinete/energizado/motivoConect.
      qaEstado: ['con', 'sin', ''],
      qaMotivo: ['en_servicio', 'onu_alarmada', 'vandalizado', 'fibra_cortada', 'falla_enrutamiento', ''],
      // Poste instalado (fue localStorage, ahora persistente en server para que el dashboard lo cuente)
      postes: ['si', 'no', ''],
      // ISP asignado al punto (override del valor original del Excel)
      isp: ['', 'METROTEL', 'F2H', 'TELVISO', 'BIBOP'],
      // Punto que por diseño NO lleva gabinete (viene de la planilla de distribución)
      sinGabinete: ['si', ''],
    };
    const freeText = { numServicio: 60, cantidadMB: 20, idDispositivo: 60, observacion: 500 }; // { campo: maxLen }
    // Lote: opciones fijas del 1 al 10 (mas '' para "sin asignar").
    closed.lote = ['','Lote 1','Lote 2','Lote 3','Lote 4','Lote 5','Lote 6','Lote 7','Lote 8','Lote 9','Lote 10'];
    closed.planFiberco = ['', 'gabinete', 'gab_postes'];
    closed.planOrden = ['', ...Array.from({ length: 200 }, (_, i) => String(i + 1))];
    // Orden en que el ISP prefiere que Fiberco instale los gabinetes (lo cargan F2H y Bibop).
    closed.ordenIsp = ['', ...Array.from({ length: 200 }, (_, i) => String(i + 1))];
    closed.upgrade = ['si', ''];
    closed.reasignar = ['si', ''];
    if (field === 'coords') {   // mover un punto en el mapa del Dashboard: solo admin
      if (!sess.isAdmin) return json(res, 403, { error: 'Solo un administrador puede mover los puntos' });
      if (!/^\d{4}$/.test(id)) return json(res, 400, { error: 'ID inválido' });
      if (!coordsValidas(value)) return json(res, 400, { error: 'La ubicación queda fuera de la zona de Pilar' });
    } else if (closed[field]) {
      if (!closed[field].includes(value)) return json(res, 400, { error: 'valor no permitido para ' + field });
    } else if (field in freeText) {
      if (typeof value !== 'string') return json(res, 400, { error: 'value debe ser string' });
      if (value.length > freeText[field]) return json(res, 400, { error: 'value demasiado largo' });
    } else {
      return json(res, 400, { error: 'field no permitido' });
    }
    const all = loadStatuses();
    const prev = (all[id] && all[id][field] && all[id][field].value) || null;
    all[id] = all[id] || {};
    all[id][field] = { value, by: sess.username, at: new Date().toISOString() };
    // Reglas automáticas del gabinete energizado:
    //
    //  A) Si al INSTALAR la conectividad (motivoConect) elige 'sin_energia'  → gabinete = 'no'.
    //  B) Si al reportar "Sin servicio" (motivoSinServicio) elige 'sin_energia' o
    //     'vandalizado'  → gabinete = 'no'.
    //  C) Si el ESTADO INSTALACIÓN ISP vuelve a 'con' (reparado), y el gabinete
    //     había quedado en 'no' PONIENDO POR AUTOMÁTICO (by empieza con 'auto'),
    //     el gabinete vuelve a 'si'.
    let autoGab = null;         // sobre gabineteEnergizado
    let autoEstado = null;      // sobre gabineteEstado
    let autoMotivoConect = null; // sobre motivoConect (Conectividad ISP)
    const setAutoGab = (nextVal, reason) => {
      const prevGab = (all[id].gabineteEnergizado && all[id].gabineteEnergizado.value) || null;
      if (prevGab !== nextVal) {
        all[id].gabineteEnergizado = { value: nextVal, by: 'auto (' + reason + ')', at: new Date().toISOString() };
        autoGab = { prev: prevGab, next: nextVal, reason };
      }
    };
    const setAutoEstado = (nextVal, reason) => {
      const prev = (all[id].gabineteEstado && all[id].gabineteEstado.value) || null;
      if (prev !== nextVal) {
        all[id].gabineteEstado = { value: nextVal, by: 'auto (' + reason + ')', at: new Date().toISOString() };
        autoEstado = { prev, next: nextVal, reason };
      }
    };
    const setAutoMotivoConect = (nextVal, reason) => {
      const prev = (all[id].motivoConect && all[id].motivoConect.value) || null;
      if (prev !== nextVal) {
        all[id].motivoConect = { value: nextVal, by: 'auto (' + reason + ')', at: new Date().toISOString() };
        autoMotivoConect = { prev, next: nextVal, reason };
      }
    };
    // A) Al INSTALAR conectividad con motivo sin_energia → apaga energizado (ámbar)
    if (field === 'motivoConect' && value === 'sin_energia') setAutoGab('no', 'sin energía');
    // "Instalada con UPS" reemplazó a esa opción y mantiene la misma regla (el gabinete no tiene energía de red)
    if (field === 'motivoConect' && value === 'con_ups') setAutoGab('no', 'con UPS');
    // A') Al INSTALAR conectividad con motivo vandalizado → gabinete = vandalizado + energizado = SIN SERVICIO
    if (field === 'motivoConect' && value === 'vandalizado') {
      setAutoEstado('vandalizado', 'vandalizado');
      setAutoGab('no', 'vandalizado');
    }
    // B) Estado ISP sin servicio con motivo sin_energia → apaga energizado (ámbar)
    if (field === 'motivoSinServicio' && value === 'sin_energia') setAutoGab('no', 'sin energía');
    // B') Estado ISP sin servicio con motivo VANDALIZADO → gabinete estado='vandalizado' + energizado='no' con reason 'vandalizado'
    if (field === 'motivoSinServicio' && value === 'vandalizado') {
      setAutoEstado('vandalizado', 'vandalizado');
      setAutoGab('no', 'vandalizado');
    }
    // B'') "Instalación de cámara" con motivo ONU alarmada / Fibra cortada / Falla de enrutamiento:
    // se refleja en la Conectividad ISP (motivoConect) sin cambiar gabinete/energizado.
    if (field === 'motivoSinServicio' && (value === 'onu_alarmada' || value === 'fibra_cortada' || value === 'falla_enrutamiento')) {
      setAutoMotivoConect(value, MOTIVO_LABEL[value] || value);
    }
    // D) QA: mismas reglas de cascada que motivoSinServicio (aplican en paralelo)
    if (field === 'qaMotivo' && value === 'vandalizado') {
      setAutoEstado('vandalizado', 'QA vandalizado');
      setAutoGab('no', 'QA vandalizado');
    }
    if (field === 'qaMotivo' && (value === 'onu_alarmada' || value === 'fibra_cortada' || value === 'falla_enrutamiento')) {
      setAutoMotivoConect(value, 'QA ' + (MOTIVO_LABEL[value] || value));
    }
    // C) Reparado: estadoConect vuelve a 'con'
    if (field === 'estadoConect' && value === 'con' && prev === 'sin') {
      const gab = all[id].gabineteEnergizado;
      if (gab && gab.value === 'no' && typeof gab.by === 'string' && gab.by.startsWith('auto')) {
        setAutoGab('si', 'reparado');
      }
      const est = all[id].gabineteEstado;
      if (est && est.value === 'vandalizado' && typeof est.by === 'string' && est.by.startsWith('auto')) {
        setAutoEstado('si', 'reparado');
      }
      const mc = all[id].motivoConect;
      if (mc && (mc.value === 'onu_alarmada' || mc.value === 'fibra_cortada' || mc.value === 'falla_enrutamiento') &&
          typeof mc.by === 'string' && mc.by.startsWith('auto')) {
        setAutoMotivoConect('en_servicio', 'reparado');
      }
    }
    // C') Reparado por QA: qaEstado vuelve a 'con' → mismas restauraciones que C
    if (field === 'qaEstado' && value === 'con' && prev === 'sin') {
      const gab = all[id].gabineteEnergizado;
      if (gab && gab.value === 'no' && typeof gab.by === 'string' && gab.by.startsWith('auto')) {
        setAutoGab('si', 'QA reparado');
      }
      const est = all[id].gabineteEstado;
      if (est && est.value === 'vandalizado' && typeof est.by === 'string' && est.by.startsWith('auto')) {
        setAutoEstado('si', 'QA reparado');
      }
      const mc = all[id].motivoConect;
      if (mc && (mc.value === 'onu_alarmada' || mc.value === 'fibra_cortada' || mc.value === 'falla_enrutamiento') &&
          typeof mc.by === 'string' && mc.by.startsWith('auto')) {
        setAutoMotivoConect('en_servicio', 'QA reparado');
      }
    }
    saveStatuses(all);
    appendLog({ ts: new Date().toISOString(), by: sess.username, id, field, prev, next: value });
    if (autoGab) {
      appendLog({ ts: new Date().toISOString(), by: 'sistema (auto)', id, field: 'gabineteEnergizado', prev: autoGab.prev, next: autoGab.next });
    }
    if (autoEstado) {
      appendLog({ ts: new Date().toISOString(), by: 'sistema (auto)', id, field: 'gabineteEstado', prev: autoEstado.prev, next: autoEstado.next });
    }
    if (autoMotivoConect) {
      appendLog({ ts: new Date().toISOString(), by: 'sistema (auto)', id, field: 'motivoConect', prev: autoMotivoConect.prev, next: autoMotivoConect.next });
    }
    // Los emails automáticos por cambio fueron DESACTIVADOS: ahora el operador
    // dispara un único email por punto con el botón "CAMBIO DE ESTADO" del portal,
    // que hace POST /api/status/notify y envía todos los cambios acumulados.
    return json(res, 200, { ok: true, prev, next: value, autoGab, autoEstado, autoMotivoConect });
  }

  // Enviar 1 email con los cambios RECIENTES del punto (últimos 15 minutos).
  // El historial completo del punto queda disponible expandiendo el ID en el portal;
  // el email debe ser corto y mostrar solo la edición que está haciendo el operador ahora.
  if (m === 'POST' && url === '/api/status/notify') {
    let body = {}; try { body = JSON.parse(await readBody(req)); } catch {}
    const id = String(body.id || '').trim();
    if (!id) return json(res, 400, { error: 'falta id' });
    if (scope() && !scope().has(id)) return json(res, 403, { error: 'Ese punto no pertenece a tu ISP' });
    const all = loadStatuses();
    const lastAt = all[id] && all[id].lastNotifiedAt ? all[id].lastNotifiedAt : null;
    // Ventana: últimos 15 minutos, pero nunca cambios ya notificados.
    const WINDOW_MS = 15 * 60 * 1000;
    const cutoffTime = new Date(Date.now() - WINDOW_MS).toISOString();
    const cutoff = (lastAt && lastAt > cutoffTime) ? lastAt : cutoffTime;
    let entries = [];
    if (fs.existsSync(STATUS_LOG)) {
      const raw = fs.readFileSync(STATUS_LOG, 'utf8').split('\n').filter(Boolean);
      entries = raw.map(l => { try { return JSON.parse(l); } catch { return null; } })
                   .filter(Boolean)
                   .filter(e => String(e.id) === id && e.ts > cutoff)
                   // Las fotos borradas no se informan por mail (ni la subida ni el borrado).
                   .filter(e => e.field !== 'fotoBorrada' && !(e.field === 'foto' && !fs.existsSync(path.join(PHOTOS_DIR, id, String(e.next)))));
    }
    if (!entries.length) {
      return json(res, 200, { ok: true, notified: 0, msg: 'Sin cambios recientes para notificar' });
    }
    entries.sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
    // De cada campo, dejar solo el ÚLTIMO cambio (evita listar SÍ→NO→SÍ como 3 entradas).
    const lastByField = {};
    for (const e of entries) lastByField[e.field] = e;
    entries = Object.values(lastByField).sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
    const nowIso = new Date().toISOString();
    notifyChangesSummary({ id, cam: body.cam || null, by: sess.username, entries })
      .catch(e => console.log('[notify batch] error:', e.message));
    all[id] = all[id] || {};
    all[id].lastNotifiedAt = nowIso;
    saveStatuses(all);
    return json(res, 200, { ok: true, notified: entries.length, at: nowIso });
  }
  // Historial (últimas N entradas del log)
  if (m === 'GET' && url === '/api/gabinetes/instalados') {
    const lista = gabinetesInstalados();
    return json(res, 200, scope() ? lista.filter(g => scope().has(g.id)) : lista);
  }

  if (m === 'GET' && url === '/api/status/log') {
    try {
      if (!fs.existsSync(STATUS_LOG)) return json(res, 200, []);
      // Filtro opcional por id y por field (query string)
      const q = new URLSearchParams((req.url.split('?')[1]) || '');
      const filterId    = q.get('id');
      const filterField = q.get('field');
      const raw = fs.readFileSync(STATUS_LOG, 'utf8').split('\n').filter(Boolean);
      let entries = raw.map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
      if (filterId)    entries = entries.filter(e => String(e.id) === filterId);
      if (filterField) entries = entries.filter(e => e.field === filterField);
      if (scope()) {
        entries = entries.filter(e => scope().has(String(e.id)))
          .map(e => e.field === 'lote' ? { ...e, prev: e.prev ? maskLote(String(e.prev)) : e.prev, next: e.next ? maskLote(String(e.next)) : e.next } : e);
      }
      // Últimos 500 (más antiguos primero → los invertimos para mostrar los más nuevos arriba)
      return json(res, 200, entries.slice(-500).reverse());
    } catch (e) { return json(res, 500, { error: String(e) }); }
  }

  // Fotos por punto: subida, listado y descarga individual
  if (m === 'POST' && url === '/api/photo') {
    try {
      let Busboy;
      try { Busboy = require('busboy'); } catch (e) { return json(res, 500, { error: 'busboy no disponible en el servidor', detail: e.message }); }
      const bb = Busboy({ headers: req.headers, limits: { fileSize: MAX_PHOTO_MB * 1024 * 1024, files: 1 } });
      const parts = {};
      const fileP = new Promise((resolve, reject) => {
        bb.on('field', (name, val) => { parts[name] = val; });
        bb.on('file', (name, file, info) => {
          const originalName = info.filename || 'foto';
          const cleanName = originalName.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80);
          const ts = new Date().toISOString().replace(/[:.]/g, '-');
          const chunks = []; let size = 0; let truncated = false;
          file.on('data', c => { chunks.push(c); size += c.length; });
          file.on('limit', () => { truncated = true; });
          file.on('end', () => resolve({ originalName: cleanName, ts, buf: Buffer.concat(chunks), size, mime: info.mimeType, truncated }));
          file.on('error', reject);
        });
        bb.on('error', reject);
        bb.on('close', () => setTimeout(() => resolve(null), 50));
      });
      req.pipe(bb);
      const info = await fileP;
      if (!info) return json(res, 400, { error: 'no se recibió ningún archivo' });
      if (info.truncated) return json(res, 413, { error: 'foto demasiado grande (máx ' + MAX_PHOTO_MB + ' MB)' });
      if (info.size === 0) return json(res, 400, { error: 'archivo vacío' });
      const idClean = String(parts.id || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 32);
      if (!idClean) return json(res, 400, { error: 'falta id' });
      if (scope() && !scope().has(idClean)) return json(res, 403, { error: 'Ese punto no pertenece a tu ISP' });
      if (!info.mime || !info.mime.startsWith('image/')) return json(res, 400, { error: 'solo se aceptan imágenes' });

      const dir = path.join(PHOTOS_DIR, idClean);
      fs.mkdirSync(dir, { recursive: true });
      const ext = (info.originalName.match(/\.[A-Za-z0-9]+$/) || ['.jpg'])[0].toLowerCase();
      const finalName = info.ts + '__' + info.originalName;
      const filePath = path.join(dir, finalName);
      fs.writeFileSync(filePath, info.buf);
      // Metadata sidecar
      const meta = {
        id: idClean, file: finalName, size: info.size, mime: info.mime,
        by: sess.username, at: new Date().toISOString(),
        caption: (parts.caption || '').toString().slice(0, 300),
      };
      fs.writeFileSync(filePath + '.json', JSON.stringify(meta, null, 2));
      appendLog({ ts: meta.at, by: sess.username, id: idClean, field: 'foto', prev: null, next: finalName });
      // Email automático DESACTIVADO: se envía todo junto con el botón "CAMBIO DE ESTADO".
      let cam = null; try { cam = parts.cam ? JSON.parse(parts.cam) : null; } catch {}
      return json(res, 200, { ok: true, file: finalName, size: info.size });
    } catch (e) {
      return json(res, 500, { error: 'no se pudo procesar la foto', detail: String(e) });
    }
  }
  // Borrar una foto: el admin, cualquiera; un técnico (ej.: Fiberco), solo las que subió él.
  const puedeBorrarFoto = meta => sess.isAdmin || (sess.isTecnico && !!meta.by && meta.by === sess.username);
  if (m === 'POST' && url === '/api/photo/delete') {
    try {
      const body = await readJson(req);
      const idClean = String(body.id || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 32);
      const file = String(body.file || '');
      if (!idClean || !file) return json(res, 400, { error: 'faltan id o file' });
      if (scope() && !scope().has(idClean)) return json(res, 403, { error: 'Ese punto no pertenece a tu ISP' });
      const dir = path.join(PHOTOS_DIR, idClean);
      // Solo se acepta un nombre que exista tal cual en la carpeta del punto.
      if (!fs.existsSync(dir) || file.endsWith('.json') || !fs.readdirSync(dir).includes(file)) return json(res, 404, { error: 'La foto ya no existe' });
      const filePath = path.join(dir, file);
      let meta = {}; try { meta = JSON.parse(fs.readFileSync(filePath + '.json', 'utf8')); } catch {}
      if (!puedeBorrarFoto(meta)) return json(res, 403, { error: 'Solo podés borrar las fotos que subiste vos' });
      const trash = path.join(PHOTOS_TRASH, idClean);
      fs.mkdirSync(trash, { recursive: true });
      fs.renameSync(filePath, path.join(trash, file));
      if (fs.existsSync(filePath + '.json')) fs.renameSync(filePath + '.json', path.join(trash, file + '.json'));
      appendLog({ ts: new Date().toISOString(), by: sess.username, id: idClean, field: 'fotoBorrada', prev: file, next: null });
      return json(res, 200, { ok: true });
    } catch (e) { return json(res, 500, { error: 'no se pudo borrar la foto', detail: String(e) }); }
  }
  // Cantidad de fotos de cada punto: { "2006": 2, ... } (un usuario de ISP solo recibe las de sus puntos).
  if (m === 'GET' && url === '/api/photos/counts') {
    try {
      const out = {};
      if (fs.existsSync(PHOTOS_DIR)) {
        for (const d of fs.readdirSync(PHOTOS_DIR, { withFileTypes: true })) {
          if (!d.isDirectory()) continue;
          const n = fs.readdirSync(path.join(PHOTOS_DIR, d.name)).filter(f => !f.endsWith('.json')).length;
          if (n) out[d.name] = n;
        }
      }
      return json(res, 200, scope() ? pickIds(out, scope()) : out);
    } catch (e) { return json(res, 500, { error: String(e) }); }
  }
  if (m === 'GET' && url === '/api/photos') {
    try {
      const q = new URLSearchParams((req.url.split('?')[1]) || '');
      const idClean = String(q.get('id') || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 32);
      if (!idClean) return json(res, 400, { error: 'falta id' });
      if (scope() && !scope().has(idClean)) return json(res, 403, { error: 'Ese punto no pertenece a tu ISP' });
      const dir = path.join(PHOTOS_DIR, idClean);
      if (!fs.existsSync(dir)) return json(res, 200, []);
      const files = fs.readdirSync(dir).filter(f => !f.endsWith('.json'));
      const list = files.map(f => {
        let meta = {};
        try { meta = JSON.parse(fs.readFileSync(path.join(dir, f + '.json'), 'utf8')); } catch {}
        return { file: f, url: '/photos/' + idClean + '/' + encodeURIComponent(f),
                 by: meta.by || '—', at: meta.at || '', caption: meta.caption || '', size: meta.size || 0,
                 canDelete: puedeBorrarFoto(meta) };
      }).sort((a, b) => (b.at || '').localeCompare(a.at || ''));
      return json(res, 200, list);
    } catch (e) { return json(res, 500, { error: String(e) }); }
  }
  if (m === 'GET' && url.startsWith('/photos/')) {
    const parts = url.split('/').filter(Boolean); // ['photos', id, filename]
    if (parts.length !== 3) return json(res, 400, { error: 'ruta inválida' });
    const idClean = parts[1].replace(/[^A-Za-z0-9_-]/g, '');
    if (scope() && !scope().has(idClean)) { res.writeHead(403); return res.end('sin acceso'); }
    const fileName = decodeURIComponent(parts[2]).replace(/[\\/]/g, '');
    const filePath = path.join(PHOTOS_DIR, idClean, fileName);
    if (!fs.existsSync(filePath)) { res.writeHead(404); return res.end('foto no encontrada'); }
    let meta = {}; try { meta = JSON.parse(fs.readFileSync(filePath + '.json', 'utf8')); } catch {}
    res.writeHead(200, {
      'Content-Type': meta.mime || 'application/octet-stream',
      'Cache-Control': 'private, max-age=300',
    });
    return res.end(fs.readFileSync(filePath));
  }

  // Links del botón PDF: siempre al portal (/api/pdf/<id>), que sirve su copia del plano y,
  // si no la tiene, redirige al link original de OneDrive.
  if (m === 'GET' && url === '/api/hyperlinks') {
    try {
      const out = {};
      for (const id of Object.keys(loadLinks())) out[id] = '/api/pdf/' + encodeURIComponent(id);
      for (const id of Object.keys(pdfIndex().porId)) out[id] = '/api/pdf/' + encodeURIComponent(id);
      return json(res, 200, scope() ? pickIds(out, scope()) : out);
    } catch (e) { return json(res, 500, { error: String(e) }); }
  }
  // Plano PDF de un punto, servido por el portal (no depende de permisos de OneDrive).
  const pdfM = m === 'GET' && url.match(/^\/api\/pdf\/(\d{3,6})$/);
  if (pdfM) {
    const id = pdfM[1];
    if (scope() && !scope().has(id)) return json(res, 404, { error: 'No encontrado' });
    const file = pdfDeId(id);
    if (file) {
      const st = fs.statSync(file);
      res.writeHead(200, { 'Content-Type': 'application/pdf', 'Content-Length': st.size, 'Cache-Control': 'no-store',
        'Content-Disposition': "inline; filename*=UTF-8''" + encodeURIComponent(path.basename(file)) });
      return fs.createReadStream(file).pipe(res);
    }
    const link = loadLinks()[id];
    if (link && /^https:\/\//i.test(link)) return redirect(res, link);
    res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end('<!doctype html><meta charset="utf-8"><title>Sin plano</title><p style="font:16px system-ui;padding:2rem">El punto ' + id + ' todavía no tiene plano PDF cargado.</p>');
  }

  if (m === 'GET' && url === '/api/data') {
    if (!fs.existsSync(DATA_FILE)) return json(res, 404, { error: 'Todavía no hay datos cargados' });
    if (scope()) {
      const buf = excelForIds(scope());
      if (!buf) return json(res, 500, { error: 'No se pudo preparar los datos de tu ISP' });
      res.writeHead(200, { 'Content-Type': XLSX_TYPE, 'Cache-Control': 'no-store' });
      return res.end(buf);
    }
    res.writeHead(200, { 'Content-Type': XLSX_TYPE, 'Cache-Control': 'no-store' });
    return res.end(fs.readFileSync(DATA_FILE));
  }

  if (m === 'GET' && (url === '/' || url === '/index.html')) return serveFile(res, 'index.html', 'text/html; charset=utf-8');

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('No encontrado');
}

server.listen(PORT, () => console.log(`Dashboard Camaras (login) escuchando en :${PORT}`));
