/* =========================================================
   ROT N DIRT — Self-Hosted E-Commerce Server + Protected Admin Panel
   - Zero external npm dependencies (100% built-in Node.js modules)
   - Server-side Admin Authentication (scrypt hash + HttpOnly session cookie + rate limit)
   - Blocks public HTTP access to /data, /private, /.env, /server.js
   - Gates /admin (served from private/admin.html) strictly to logged-in Admin
   - Full Admin CRUD for Products (with image upload), Orders, Live Tracking & Settings
   ========================================================= */
const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const vm = require("vm");

const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, "data");
const PRIVATE_DIR = path.join(ROOT, "private");
const PRODUCTS_IMG_DIR = path.join(ROOT, "assets", "img", "products");
const LIFESTYLE_IMG_DIR = path.join(ROOT, "assets", "img", "lifestyle");
const ORDERS_FILE = path.join(DATA_DIR, "orders.json");
const PRODUCTS_JSON_FILE = path.join(DATA_DIR, "products.json");
const SITE_MEDIA_FILE = path.join(DATA_DIR, "site-media.json");
const PRODUCTS_JS_FILE = path.join(ROOT, "assets", "js", "products.js");
const ADMIN_AUTH_FILE = path.join(PRIVATE_DIR, "admin-auth.json");
const USERS_FILE = path.join(PRIVATE_DIR, "users.json");
const SESSIONS_FILE = path.join(PRIVATE_DIR, "sessions.json");
const ENV_FILE = path.join(ROOT, ".env");

// In-memory stores (mirrored to private/sessions.json so restarts never log users/admin out)
const sseClients = new Map();
const adminSessions = new Map(); // token -> { username, email, expiresAt }
const userSessions = new Map();  // token -> { userId, expiresAt }
const loginAttempts = new Map(); // ip -> { count, resetAt }

function loadSessionsFromDisk() {
  try {
    if (!fs.existsSync(PRIVATE_DIR)) fs.mkdirSync(PRIVATE_DIR, { recursive: true });
    if (!fs.existsSync(SESSIONS_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(SESSIONS_FILE, "utf8"));
    const now = Date.now();
    if (raw && raw.admin && typeof raw.admin === "object") {
      for (const [tok, val] of Object.entries(raw.admin)) {
        if (val && val.expiresAt > now) adminSessions.set(tok, val);
      }
    }
    if (raw && raw.user && typeof raw.user === "object") {
      for (const [tok, val] of Object.entries(raw.user)) {
        if (val && val.expiresAt > now) userSessions.set(tok, val);
      }
    }
  } catch (e) {}
}

function saveSessionsToDisk() {
  try {
    if (!fs.existsSync(PRIVATE_DIR)) fs.mkdirSync(PRIVATE_DIR, { recursive: true });
    const now = Date.now();
    const adminObj = {};
    for (const [tok, val] of adminSessions.entries()) {
      if (val && val.expiresAt > now) adminObj[tok] = val;
    }
    const userObj = {};
    for (const [tok, val] of userSessions.entries()) {
      if (val && val.expiresAt > now) userObj[tok] = val;
    }
    const tmp = SESSIONS_FILE + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify({ admin: adminObj, user: userObj }, null, 2) + "\n", "utf8");
    fs.renameSync(tmp, SESSIONS_FILE);
  } catch (e) {}
}

loadSessionsFromDisk();

const SESSION_COOKIE = "rnd_admin_sid";
const USER_COOKIE = "rnd_user_sid";
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

/* ---------- Env Config Reader & Writer ---------- */
function readEnv() {
  const env = {
    WHATSAPP_NUMBER: "6281234567890",
    STORE_NAME: "Rot n Dirt",
    CONTACT_EMAIL: "seanse857@gmail.com",
    HOST: "0.0.0.0",
    PORT: "3000",
    BANK_NAME: "BCA",
    BANK_ACCOUNT_NUMBER: "",
    BANK_ACCOUNT_HOLDER: "Rot n Dirt Studio",
    ADMIN_USERNAME: "admin",
    ADMIN_EMAIL: "seanse857@gmail.com",
    ADMIN_PASSWORD: "rotndirt2026",
    BINDERBYTE_API_KEY: ""
  };
  for (const key of Object.keys(env)) {
    if (process.env[key] != null && String(process.env[key]).trim() !== "") {
      env[key] = String(process.env[key]).trim();
    }
  }
  try {
    if (fs.existsSync(ENV_FILE)) {
      const lines = fs.readFileSync(ENV_FILE, "utf8").split(/\r?\n/);
      for (const raw of lines) {
        const line = raw.trim();
        if (!line || line.startsWith("#")) continue;
        const idx = line.indexOf("=");
        if (idx === -1) continue;
        const key = line.slice(0, idx).trim();
        const val = line.slice(idx + 1).trim().replace(/^["']|["']$/g, "");
        if (key) env[key] = val;
      }
    }
  } catch (e) {}
  return env;
}

function updateEnvKeys(updates) {
  const current = readEnv();
  const merged = Object.assign({}, current, updates);
  const content = [
    "# =========================================================",
    "# KONFIGURASI TOKO ROT N DIRT (SELF-HOSTED)",
    "# =========================================================",
    `WHATSAPP_NUMBER=${merged.WHATSAPP_NUMBER || "6281234567890"}`,
    `STORE_NAME=${merged.STORE_NAME || "Rot n Dirt"}`,
    `CONTACT_EMAIL=${merged.CONTACT_EMAIL || "seanse857@gmail.com"}`,
    `HOST=${merged.HOST || "0.0.0.0"}`,
    `PORT=${merged.PORT || "3000"}`,
    "",
    "# =========================================================",
    "# REKENING PEMBAYARAN MANUAL (LUAR TEGAL / TRANSFER)",
    "# =========================================================",
    `BANK_NAME=${merged.BANK_NAME || "BCA"}`,
    `BANK_ACCOUNT_NUMBER=${merged.BANK_ACCOUNT_NUMBER || ""}`,
    `BANK_ACCOUNT_HOLDER=${merged.BANK_ACCOUNT_HOLDER || (merged.STORE_NAME || "Rot n Dirt Studio")}`,
    "",
    "# =========================================================",
    "# AKUN ADMIN PANEL",
    "# =========================================================",
    `ADMIN_USERNAME=${merged.ADMIN_USERNAME || "admin"}`,
    `ADMIN_EMAIL=${merged.ADMIN_EMAIL || "seanse857@gmail.com"}`,
    `ADMIN_PASSWORD=${merged.ADMIN_PASSWORD || "rotndirt2026"}`,
    "",
    "# =========================================================",
    "# INTEGRASI TRACKING KURIR REAL-TIME (OPSIONAL)",
    "# =========================================================",
    `BINDERBYTE_API_KEY=${merged.BINDERBYTE_API_KEY || ""}`,
    ""
  ].join("\n");
  fs.writeFileSync(ENV_FILE, content, "utf8");
}

/* ---------- Password Hashing & Admin Session Security ---------- */
function hashPassword(password, salt) {
  const useSalt = salt || crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(String(password), useSalt, 64).toString("hex");
  return { salt: useSalt, hash: derived };
}

function verifyPassword(password, salt, expectedHash) {
  const derived = crypto.scryptSync(String(password), salt, 64);
  const expected = Buffer.from(expectedHash, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function ensureAdminAuthRecord() {
  if (!fs.existsSync(PRIVATE_DIR)) fs.mkdirSync(PRIVATE_DIR, { recursive: true });
  const env = readEnv();
  if (fs.existsSync(ADMIN_AUTH_FILE)) {
    try {
      const rec = JSON.parse(fs.readFileSync(ADMIN_AUTH_FILE, "utf8"));
      if (rec && rec.hash && rec.salt) {
        if (!rec.customPasswordSet && env.ADMIN_PASSWORD && !verifyPassword(env.ADMIN_PASSWORD, rec.salt, rec.hash)) {
          const { salt, hash } = hashPassword(env.ADMIN_PASSWORD);
          const refreshed = {
            username: env.ADMIN_USERNAME || rec.username || "admin",
            email: env.ADMIN_EMAIL || rec.email || "seanse857@gmail.com",
            salt,
            hash,
            updatedAt: new Date().toISOString()
          };
          fs.writeFileSync(ADMIN_AUTH_FILE, JSON.stringify(refreshed, null, 2) + "\n", "utf8");
          return refreshed;
        }
        return rec;
      }
    } catch (e) {}
  }
  const { salt, hash } = hashPassword(env.ADMIN_PASSWORD || "rotndirt2026");
  const record = {
    username: env.ADMIN_USERNAME || "admin",
    email: env.ADMIN_EMAIL || "seanse857@gmail.com",
    salt,
    hash,
    updatedAt: new Date().toISOString()
  };
  fs.writeFileSync(ADMIN_AUTH_FILE, JSON.stringify(record, null, 2) + "\n", "utf8");
  return record;
}

function verifyAdminCredentials(identifier, password) {
  const idClean = String(identifier || "").trim().toLowerCase();
  const pw = String(password || "");
  if (!idClean || !pw) return null;

  const rec = ensureAdminAuthRecord();
  const env = readEnv();

  const matchesCustomRec =
    (idClean === String(rec.username || "").toLowerCase() ||
     idClean === String(rec.email || "").toLowerCase()) &&
    verifyPassword(pw, rec.salt, rec.hash);

  if (matchesCustomRec) {
    return { username: rec.username, email: rec.email };
  }

  // Also allow current .env credentials if owner edited .env directly
  if (!rec.customPasswordSet) {
    const matchesEnvId =
      idClean === String(env.ADMIN_USERNAME || "").toLowerCase() ||
      idClean === String(env.ADMIN_EMAIL || "").toLowerCase();
    const a = Buffer.from(pw);
    const b = Buffer.from(String(env.ADMIN_PASSWORD || ""));
    if (matchesEnvId && a.length === b.length && crypto.timingSafeEqual(a, b)) {
      return { username: env.ADMIN_USERNAME, email: env.ADMIN_EMAIL };
    }
  }
  return null;
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || "";
  raw.split(";").forEach(part => {
    const idx = part.indexOf("=");
    if (idx === -1) return;
    const k = part.slice(0, idx).trim();
    const v = decodeURIComponent(part.slice(idx + 1).trim());
    if (k) out[k] = v;
  });
  return out;
}

function getAdminSession(req) {
  const cookies = parseCookies(req);
  const token = cookies[SESSION_COOKIE];
  if (!token) return null;
  const sess = adminSessions.get(token);
  if (!sess) return null;
  if (Date.now() > sess.expiresAt) {
    adminSessions.delete(token);
    saveSessionsToDisk();
    return null;
  }
  return { token, username: sess.username, email: sess.email };
}

/* ---------- Customer Accounts Store (private/users.json) ---------- */
function ensureUsersDb() {
  if (!fs.existsSync(PRIVATE_DIR)) fs.mkdirSync(PRIVATE_DIR, { recursive: true });
  if (!fs.existsSync(USERS_FILE)) fs.writeFileSync(USERS_FILE, "[]\n", "utf8");
}

function readUsers() {
  ensureUsersDb();
  try {
    const list = JSON.parse(fs.readFileSync(USERS_FILE, "utf8"));
    return Array.isArray(list) ? list : [];
  } catch (e) {
    return [];
  }
}

function writeUsers(users) {
  ensureUsersDb();
  const tmp = USERS_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(users, null, 2) + "\n", "utf8");
  fs.renameSync(tmp, USERS_FILE);
}

function sanitizeUser(u) {
  return {
    id: u.id,
    name: u.name,
    email: u.email,
    whatsapp: u.whatsapp || "",
    city: u.city || "",
    address: u.address || "",
    createdAt: u.createdAt
  };
}

function getUserSession(req) {
  const cookies = parseCookies(req);
  const token = cookies[USER_COOKIE];
  if (!token) return null;
  const sess = userSessions.get(token);
  if (!sess) return null;
  if (Date.now() > sess.expiresAt) {
    userSessions.delete(token);
    saveSessionsToDisk();
    return null;
  }
  const user = readUsers().find(u => u.id === sess.userId);
  if (!user) {
    userSessions.delete(token);
    return null;
  }
  return { token, user };
}

function normalizePhoneDigits(phone) {
  const d = String(phone || "").replace(/\D/g, "");
  if (d.startsWith("62")) return "0" + d.slice(2);
  return d;
}

function isHttpsRequest(req) {
  const proto = String((req && req.headers && req.headers["x-forwarded-proto"]) || "").split(",")[0].trim().toLowerCase();
  return Boolean(req && req.socket && req.socket.encrypted) || proto === "https";
}

function buildCookieFlags(req, maxAgeSeconds) {
  const parts = ["HttpOnly", "SameSite=Lax", "Path=/"];
  if (isHttpsRequest(req)) parts.push("Secure");
  if (typeof maxAgeSeconds === "number") parts.push(`Max-Age=${maxAgeSeconds}`);
  return parts.join("; ");
}

function checkRateLimit(ip, maxCount = 6) {
  const now = Date.now();
  const rec = loginAttempts.get(ip);
  if (!rec || now > rec.resetAt) {
    loginAttempts.set(ip, { count: 0, resetAt: now + 60 * 1000 });
    return true;
  }
  return rec.count < maxCount;
}

function recordAttempt(ip) {
  const now = Date.now();
  const rec = loginAttempts.get(ip) || { count: 0, resetAt: now + 60 * 1000 };
  rec.count += 1;
  loginAttempts.set(ip, rec);
}

const recordFailedAttempt = recordAttempt;

/* ---------- Products Database (data/products.json <-> assets/js/products.js) ---------- */
const DEFAULT_CATEGORIES = [
  { id: "all",       label: "Semua Produk" },
  { id: "new",       label: "Terbaru" },
  { id: "kaos",      label: "Kaos" },
  { id: "sweats",    label: "Sweats & Hoodie" },
  { id: "outerwear", label: "Jaket & Outerwear" },
  { id: "celana",    label: "Celana" },
  { id: "topi",      label: "Topi & Beanie" },
  { id: "aksesoris", label: "Aksesoris" }
];

const CATEGORY_LABELS = {
  kaos: "Kaos",
  sweats: "Sweats & Hoodie",
  outerwear: "Jaket & Outerwear",
  celana: "Celana",
  beanie: "Topi & Beanie",
  topi: "Topi & Beanie",
  aksesoris: "Aksesoris"
};

function ensureProductsDb() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(PRODUCTS_IMG_DIR)) fs.mkdirSync(PRODUCTS_IMG_DIR, { recursive: true });
  if (fs.existsSync(PRODUCTS_JSON_FILE)) return;

  let seeded = [];
  if (fs.existsSync(PRODUCTS_JS_FILE)) {
    try {
      const ctx = { window: {} };
      vm.createContext(ctx);
      vm.runInContext(fs.readFileSync(PRODUCTS_JS_FILE, "utf8"), ctx);
      if (Array.isArray(ctx.window.RND_PRODUCTS)) seeded = ctx.window.RND_PRODUCTS;
    } catch (e) {}
  }
  fs.writeFileSync(PRODUCTS_JSON_FILE, JSON.stringify(seeded, null, 2) + "\n", "utf8");
}

function normalizeProductStock(p) {
  const sizes = Array.isArray(p.sizes) && p.sizes.length ? p.sizes : ["Satu Ukuran"];
  const oldSold = Array.isArray(p.soldOutSizes) ? p.soldOutSizes : [];
  const rawStock = p.stock && typeof p.stock === "object" ? p.stock : {};
  const stock = {};
  const soldOutSizes = [];
  let totalStock = 0;

  for (const sz of sizes) {
    let qty;
    if (rawStock[sz] != null && !Number.isNaN(Number(rawStock[sz]))) {
      qty = Math.max(0, Math.floor(Number(rawStock[sz])));
    } else {
      qty = oldSold.includes(sz) ? 0 : 10;
    }
    stock[sz] = qty;
    totalStock += qty;
    if (qty <= 0) soldOutSizes.push(sz);
  }

  const rawGallery = Array.isArray(p.gallery) ? p.gallery : [];
  const gallery = [];
  if (p.image && String(p.image).trim()) gallery.push(String(p.image).trim());
  for (const g of rawGallery) {
    const clean = String(g || "").trim();
    if (clean && !gallery.includes(clean)) gallery.push(clean);
  }
  if (gallery.length === 0) gallery.push("assets/img/placeholder-product.svg");

  return Object.assign({}, p, {
    image: gallery[0],
    gallery: gallery.slice(0, 6),
    sizes,
    stock,
    soldOutSizes,
    totalStock
  });
}

function readProducts() {
  ensureProductsDb();
  try {
    const list = JSON.parse(fs.readFileSync(PRODUCTS_JSON_FILE, "utf8"));
    return Array.isArray(list) ? list.map(normalizeProductStock) : [];
  } catch (e) {
    return [];
  }
}

function syncProductsJsFile(products) {
  const normalized = (products || []).map(normalizeProductStock);
  const jsSource =
    "/* Auto-synced from Admin Panel (data/products.json) */\n" +
    "window.RND_CATEGORIES = " + JSON.stringify(DEFAULT_CATEGORIES, null, 2) + ";\n\n" +
    "window.RND_PRODUCTS = " + JSON.stringify(normalized, null, 2) + ";\n";
  fs.writeFileSync(PRODUCTS_JS_FILE, jsSource, "utf8");
}

function writeProducts(products) {
  ensureProductsDb();
  const normalized = (products || []).map(normalizeProductStock);
  const tmp = PRODUCTS_JSON_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(normalized, null, 2) + "\n", "utf8");
  fs.renameSync(tmp, PRODUCTS_JSON_FILE);
  syncProductsJsFile(normalized);
}

/* ---------- Site Media / Lookbook & Brand Photos (data/site-media.json) ---------- */
const DEFAULT_SITE_MEDIA = {
  logo: "assets/img/logo.svg",
  heroImage: "assets/img/lifestyle/hero-lookbook.png",
  heroCaption: "Rot n Dirt — Grit Over Glamour",
  heroLinkText: "Belanja Rilisan Terbaru",
  heroLink: "shop.html?cat=new",
  spotlightImage: "assets/img/lifestyle/hero-lookbook.png",
  spotlightCaption: "Katalog Streetwear Rot n Dirt",
  spotlightLinkText: "Belanja",
  spotlightLink: "shop.html",
  spotlightAutoProduct: true,
  aboutImage: "assets/img/lifestyle/about-workshop.jpg",
  aboutCaption: "Tentang Rot n Dirt — Tegal, ID",
  aboutLinkText: "Baca Cerita",
  qrisImage: ""
};

function ensureSiteMediaDb() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(LIFESTYLE_IMG_DIR)) fs.mkdirSync(LIFESTYLE_IMG_DIR, { recursive: true });
  if (!fs.existsSync(SITE_MEDIA_FILE)) {
    fs.writeFileSync(SITE_MEDIA_FILE, JSON.stringify(DEFAULT_SITE_MEDIA, null, 2) + "\n", "utf8");
  }
}

function readSiteMedia() {
  ensureSiteMediaDb();
  try {
    const parsed = JSON.parse(fs.readFileSync(SITE_MEDIA_FILE, "utf8"));
    return Object.assign({}, DEFAULT_SITE_MEDIA, parsed && typeof parsed === "object" ? parsed : {});
  } catch (e) {
    return Object.assign({}, DEFAULT_SITE_MEDIA);
  }
}

function writeSiteMedia(media) {
  ensureSiteMediaDb();
  const clean = Object.assign({}, DEFAULT_SITE_MEDIA, media || {}, { updatedAt: new Date().toISOString() });
  const tmp = SITE_MEDIA_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(clean, null, 2) + "\n", "utf8");
  fs.renameSync(tmp, SITE_MEDIA_FILE);
  return clean;
}

/* ---------- Koordinat Kota & Koridor Logistik Indonesia ---------- */
const HUB_COORDS = {
  "kota tegal":                 { city: "Kota Tegal", hub: "Sorting Center Rot n Dirt Tegal", lat: -6.8694, lng: 109.1402, region: "tegal" },
  "kabupaten tegal":            { city: "Kabupaten Tegal", hub: "Hub Lokal Slawi - Tegal", lat: -6.9819, lng: 109.1355, region: "tegal" },
  "kabupaten brebes":           { city: "Kabupaten Brebes", hub: "Transit Gateway Brebes", lat: -6.8706, lng: 109.0427, region: "west_near" },
  "kota cirebon":               { city: "Kota Cirebon", hub: "Hub Regional Cirebon", lat: -6.7320, lng: 108.5523, region: "west_mid" },
  "cikarang":                   { city: "Kabupaten Bekasi (Cikarang)", hub: "Main Sorting Hub Cikarang", lat: -6.3063, lng: 107.1702, region: "jabodetabek" },
  "kota bandung":               { city: "Kota Bandung", hub: "Distribution Center Bandung", lat: -6.9175, lng: 107.6191, region: "bandung" },
  "kabupaten bandung":          { city: "Kabupaten Bandung", hub: "Sub-Hub Soreang Bandung", lat: -7.0252, lng: 107.5198, region: "bandung" },
  "jakarta pusat":              { city: "Jakarta Pusat", hub: "Hub Utama Jakarta Pusat", lat: -6.1805, lng: 106.8284, region: "jabodetabek" },
  "jakarta selatan":            { city: "Jakarta Selatan", hub: "Delivery Hub Jakarta Selatan", lat: -6.2615, lng: 106.8106, region: "jabodetabek" },
  "jakarta barat":              { city: "Jakarta Barat", hub: "Sorting Hub Cengkareng Jakarta Barat", lat: -6.1683, lng: 106.7588, region: "jabodetabek" },
  "jakarta timur":              { city: "Jakarta Timur", hub: "Hub Cakung Jakarta Timur", lat: -6.2250, lng: 106.9004, region: "jabodetabek" },
  "jakarta utara":              { city: "Jakarta Utara", hub: "Hub Sunter Jakarta Utara", lat: -6.1384, lng: 106.8639, region: "jabodetabek" },
  "kota bogor":                 { city: "Kota Bogor", hub: "Delivery Hub Bogor", lat: -6.5971, lng: 106.8060, region: "jabodetabek" },
  "kota depok":                 { city: "Kota Depok", hub: "Delivery Hub Depok", lat: -6.4025, lng: 106.7942, region: "jabodetabek" },
  "kota tangerang":             { city: "Kota Tangerang", hub: "Cargo & Sorting Hub Tangerang", lat: -6.1783, lng: 106.6319, region: "jabodetabek" },
  "kota tangerang selatan":     { city: "Kota Tangerang Selatan", hub: "Delivery Hub BSD Tangsel", lat: -6.2886, lng: 106.7179, region: "jabodetabek" },
  "kota bekasi":                { city: "Kota Bekasi", hub: "Delivery Hub Bekasi", lat: -6.2383, lng: 106.9756, region: "jabodetabek" },
  "kabupaten pemalang":         { city: "Kabupaten Pemalang", hub: "Sub-Hub Pantura Pemalang", lat: -6.8906, lng: 109.3782, region: "east_near" },
  "kota pekalongan":            { city: "Kota Pekalongan", hub: "Transit Hub Pekalongan", lat: -6.8886, lng: 109.6753, region: "east_near" },
  "kota purwokerto (banyumas)": { city: "Kota Purwokerto", hub: "Hub Selatan Purwokerto", lat: -7.4244, lng: 109.2302, region: "south_near" },
  "kota semarang":              { city: "Kota Semarang", hub: "Main Distribution Hub Semarang", lat: -6.9667, lng: 110.4167, region: "east_mid" },
  "kota surakarta (solo)":      { city: "Kota Surakarta (Solo)", hub: "Transit Hub Solo", lat: -7.5755, lng: 110.8243, region: "joglosemar" },
  "kota yogyakarta":            { city: "Kota Yogyakarta", hub: "Distribution Center Yogyakarta", lat: -7.7956, lng: 110.3695, region: "joglosemar" },
  "kabupaten sleman":           { city: "Kabupaten Sleman", hub: "Delivery Hub Sleman", lat: -7.7161, lng: 110.3556, region: "joglosemar" },
  "kota surabaya":              { city: "Kota Surabaya", hub: "Main Gateway Jawa Timur Surabaya", lat: -7.2575, lng: 112.7521, region: "east_far" },
  "kota malang":                { city: "Kota Malang", hub: "Delivery Hub Malang", lat: -7.9666, lng: 112.6326, region: "malang" },
  "kota denpasar":              { city: "Kota Denpasar", hub: "Hub Regional Bali Denpasar", lat: -8.6705, lng: 115.2126, region: "outer_east" },
  "kota medan":                 { city: "Kota Medan", hub: "Air Cargo Hub Kualanamu Medan", lat: 3.5952, lng: 98.6722, region: "sumatera" },
  "kota palembang":             { city: "Kota Palembang", hub: "Cargo Hub Palembang", lat: -2.9761, lng: 104.7754, region: "sumatera" },
  "kota makassar":              { city: "Kota Makassar", hub: "Air Gateway Sultan Hasanuddin Makassar", lat: -5.1477, lng: 119.4327, region: "outer_east" },
  "kota balikpapan":            { city: "Kota Balikpapan", hub: "Cargo Hub Sepinggan Balikpapan", lat: -1.2379, lng: 116.8529, region: "outer_east" },
  "kota banjarmasin":           { city: "Kota Banjarmasin", hub: "Cargo Hub Syamsudin Noor Banjarmasin", lat: -3.3194, lng: 114.5908, region: "outer_east" }
};

function resolveDestinationNode(cityName, countryName) {
  const key = String(cityName || "").trim().toLowerCase();
  if (key.includes("international") || key.includes("luar negeri") || countryName) {
    const countryClean = String(countryName || "Worldwide").trim();
    return {
      city: "Tujuan Internasional (" + countryClean + ")",
      hub: "DHL / EMS International Delivery (" + countryClean + ")",
      lat: 2.25,
      lng: 102.25,
      region: "international"
    };
  }
  if (HUB_COORDS[key]) return HUB_COORDS[key];
  for (const k of Object.keys(HUB_COORDS)) {
    if (key.includes(k) || k.includes(key)) return HUB_COORDS[k];
  }
  return {
    city: String(cityName || "Kota Tujuan").trim(),
    hub: "Delivery Hub " + String(cityName || "Tujuan").trim(),
    lat: -6.45,
    lng: 107.9,
    region: "west_mid"
  };
}

function buildRouteForOrder(cityName, countryName) {
  const origin = HUB_COORDS["kota tegal"];
  const dest = resolveDestinationNode(cityName, countryName);
  const stops = [];
  const pushStop = (node, stageTitle, desc) => {
    stops.push({ city: node.city, hub: node.hub, lat: node.lat, lng: node.lng, stageTitle, desc });
  };

  pushStop(origin, "Paket Diserahkan di Kota Tegal", "Pesanan Rot n Dirt telah dikemas, mendapat nomor resi, dan masuk ke Sorting Center Kota Tegal.");

  if (dest.region === "international") {
    pushStop(
      { city: "Kota Tangerang (Bandara Soetta)", hub: "International Export Air Gateway (CGK)", lat: -6.1275, lng: 106.6537 },
      "Paket Tiba di Gateway Ekspor Internasional CGK",
      "Paket selesai proses bea cukai ekspor di Bandara Internasional Soekarno-Hatta dan siap terbang ke negara tujuan."
    );
    pushStop(
      dest,
      "Paket Tiba di " + dest.city,
      "Paket telah tiba di negara tujuan dan diproses pengantaran kurir internasional ke alamat penerima."
    );
    return stops;
  }

  if (dest.region === "tegal") {
    if (dest.city === "Kabupaten Tegal") {
      pushStop(dest, "Paket Tiba di Kabupaten Tegal", "Kurir lokal sedang menuju alamat penerima di wilayah Kabupaten Tegal.");
    }
    stops.push({
      city: dest.city,
      hub: "Pengantaran Kurir Lokal (" + dest.city + ")",
      lat: dest.lat - 0.012,
      lng: dest.lng + 0.01,
      stageTitle: "Paket Tiba di Alamat Tujuan (" + dest.city + ")",
      desc: "Kurir lokal Rot n Dirt telah tiba di titik alamat penerima."
    });
    return stops;
  }

  if (dest.region === "west_near") {
    pushStop(dest, "Paket Tiba di " + dest.city, "Paket telah tiba di " + dest.hub + " dan siap diantar kurir ke alamat Anda.");
  } else if (dest.region === "west_mid") {
    pushStop(HUB_COORDS["kabupaten brebes"], "Paket Tiba di Kabupaten Brebes", "Paket transit melewati jalur Pantura Barat di Gateway Brebes.");
    pushStop(dest, "Paket Tiba di " + dest.city, "Paket telah tiba di " + dest.hub + " dan dijadwalkan pengantaran ke alamat penerima.");
  } else if (dest.region === "bandung") {
    pushStop(HUB_COORDS["kabupaten brebes"], "Paket Tiba di Kabupaten Brebes", "Paket keluar dari Tegal dan transit di Gateway Brebes.");
    pushStop(HUB_COORDS["kota cirebon"], "Paket Tiba di Kota Cirebon", "Paket tiba di Hub Regional Cirebon untuk pengalihan koridor Tol Cisumdawu / Cipali.");
    pushStop(dest, "Paket Tiba di " + dest.city, "Paket telah tiba di " + dest.hub + " dan dibawa kurir menuju alamat penerima.");
  } else if (dest.region === "jabodetabek") {
    pushStop(HUB_COORDS["kota cirebon"], "Paket Tiba di Kota Cirebon", "Paket tiba di Hub Regional Cirebon dalam perjalanan koridor Pantura-Cikampek.");
    pushStop(HUB_COORDS["cikarang"], "Paket Tiba di Kabupaten Bekasi (Cikarang)", "Paket tiba di Main Sorting Hub Cikarang untuk penyortiran wilayah Jabodetabek.");
    if (dest.city !== "Kabupaten Bekasi (Cikarang)") {
      pushStop(dest, "Paket Tiba di " + dest.city, "Paket telah tiba di " + dest.hub + " dan sedang diantar kurir ke alamat Anda.");
    }
  } else if (dest.region === "sumatera") {
    pushStop(HUB_COORDS["kota cirebon"], "Paket Tiba di Kota Cirebon", "Paket transit di Hub Regional Cirebon menuju Kargo Udara Jakarta.");
    pushStop(HUB_COORDS["kota tangerang"], "Paket Tiba di Kota Tangerang", "Paket tiba di Cargo Air Hub Bandara Soekarno-Hatta untuk penerbangan lintas pulau.");
    pushStop(dest, "Paket Tiba di " + dest.city, "Paket mendarat dan tiba di " + dest.hub + ", siap diantar ke alamat penerima.");
  } else if (dest.region === "south_near") {
    pushStop(HUB_COORDS["kabupaten tegal"], "Paket Tiba di Kabupaten Tegal", "Paket melewati jalur selatan Slawi - Bumiayu.");
    pushStop(dest, "Paket Tiba di " + dest.city, "Paket telah tiba di " + dest.hub + " dan sedang dibawa kurir pengantar.");
  } else if (dest.region === "east_near") {
    if (dest.city !== "Kabupaten Pemalang") {
      pushStop(HUB_COORDS["kabupaten pemalang"], "Paket Tiba di Kabupaten Pemalang", "Paket transit melewati Sub-Hub Pantura Pemalang.");
    }
    pushStop(dest, "Paket Tiba di " + dest.city, "Paket telah tiba di " + dest.hub + " dan segera diantar ke alamat penerima.");
  } else if (dest.region === "east_mid") {
    pushStop(HUB_COORDS["kota pekalongan"], "Paket Tiba di Kota Pekalongan", "Paket tiba di Transit Hub Pekalongan jalur Pantura Timur.");
    pushStop(dest, "Paket Tiba di " + dest.city, "Paket telah tiba di " + dest.hub + " dan sedang dibawa kurir pengantar.");
  } else if (dest.region === "joglosemar") {
    pushStop(HUB_COORDS["kota pekalongan"], "Paket Tiba di Kota Pekalongan", "Paket tiba di Transit Hub Pekalongan.");
    pushStop(HUB_COORDS["kota semarang"], "Paket Tiba di Kota Semarang", "Paket tiba di Main Distribution Hub Semarang untuk koneksi jalur selatan.");
    if (dest.city !== "Kota Surakarta (Solo)" && dest.city !== "Kota Yogyakarta") {
      pushStop(HUB_COORDS["kota yogyakarta"], "Paket Tiba di Kota Yogyakarta", "Paket tiba di Distribution Center Yogyakarta.");
    }
    pushStop(dest, "Paket Tiba di " + dest.city, "Paket telah tiba di " + dest.hub + " dan sedang diantar kurir ke alamat Anda.");
  } else if (dest.region === "east_far" || dest.region === "malang") {
    pushStop(HUB_COORDS["kota pekalongan"], "Paket Tiba di Kota Pekalongan", "Paket transit di Hub Pekalongan.");
    pushStop(HUB_COORDS["kota semarang"], "Paket Tiba di Kota Semarang", "Paket tiba di Main Distribution Hub Semarang menuju Tol Trans-Jawa Timur.");
    if (dest.region === "malang") {
      pushStop(HUB_COORDS["kota surabaya"], "Paket Tiba di Kota Surabaya", "Paket tiba di Main Gateway Jawa Timur Surabaya.");
    }
    pushStop(dest, "Paket Tiba di " + dest.city, "Paket telah tiba di " + dest.hub + " dan dibawa kurir menuju alamat penerima.");
  } else {
    pushStop(HUB_COORDS["kota semarang"], "Paket Tiba di Kota Semarang", "Paket tiba di Main Distribution Hub Semarang.");
    pushStop(HUB_COORDS["kota surabaya"], "Paket Tiba di Kota Surabaya", "Paket tiba di Gateway Kargo Udara/Laut Surabaya untuk pengiriman antarpulau.");
    pushStop(dest, "Paket Tiba di " + dest.city, "Paket mendarat dan tiba di " + dest.hub + ", sedang diproses kurir pengantar.");
  }

  stops.push({
    city: dest.city,
    hub: "Alamat Penerima — " + dest.city,
    lat: Number((dest.lat + 0.008).toFixed(4)),
    lng: Number((dest.lng + 0.008).toFixed(4)),
    stageTitle: "Paket Diterima di " + dest.city,
    desc: "Paket telah berhasil diterima di alamat tujuan di " + dest.city + "."
  });

  return stops;
}

function generateAwb(shipping) {
  const id = String((shipping && shipping.id) || "").toLowerCase();
  const digits = String(Date.now()).slice(-8) + Math.floor(10 + Math.random() * 89);
  if (id.includes("jne")) return "JNE" + digits;
  if (id.includes("jnt")) return "JP" + digits;
  if (id.includes("sicepat")) return "004" + digits;
  return "RND" + digits;
}

function mapCourierCode(shipping) {
  const id = String((shipping && shipping.id) || "").toLowerCase();
  if (id.includes("jne")) return "jne";
  if (id.includes("jnt")) return "jnt";
  if (id.includes("sicepat")) return "sicepat";
  return "jne";
}

function ensureOrderTracking(order) {
  if (order.tracking && Array.isArray(order.tracking.route) && order.tracking.route.length > 0) {
    return false;
  }
  const route = buildRouteForOrder(order.customer && order.customer.city, order.customer && order.customer.country);
  const awb = generateAwb(order.shipping);
  const first = route[0];
  const ts = order.paidAt || order.createdAt || new Date().toISOString();

  order.tracking = {
    awb,
    courierCode: mapCourierCode(order.shipping),
    courierName: (order.shipping && order.shipping.label) || "Ekspedisi Reguler",
    currentIndex: 0,
    isDelivered: false,
    currentCity: first.city,
    livePos: { lat: first.lat, lng: first.lng },
    updatedAt: ts,
    route,
    history: [
      {
        index: 0,
        city: first.city,
        hub: first.hub,
        title: first.stageTitle,
        desc: first.desc,
        lat: first.lat,
        lng: first.lng,
        timestamp: ts
      }
    ],
    notifications: [
      {
        id: "NTF-" + Date.now(),
        type: "ORIGIN_DISPATCH",
        city: first.city,
        message: "Paket tiba di " + first.city + " (" + first.hub + ")",
        detail: first.desc,
        timestamp: ts
      }
    ]
  };
  return true;
}

/* ---------- Orders DB Helpers ---------- */
function ensureOrdersDb() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(ORDERS_FILE)) fs.writeFileSync(ORDERS_FILE, "[]\n", "utf8");
}

function readOrders() {
  ensureOrdersDb();
  try {
    const parsed = JSON.parse(fs.readFileSync(ORDERS_FILE, "utf8"));
    if (!Array.isArray(parsed)) return [];
    let mutated = false;
    for (const o of parsed) {
      if (ensureOrderTracking(o)) mutated = true;
    }
    if (mutated) writeOrders(parsed);
    return parsed;
  } catch (e) {
    return [];
  }
}

function writeOrders(orders) {
  ensureOrdersDb();
  const tmp = ORDERS_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(orders, null, 2) + "\n", "utf8");
  fs.renameSync(tmp, ORDERS_FILE);
}

function advanceOrderTracking(order, action, customPayload) {
  const tr = order.tracking;
  const nowIso = new Date().toISOString();
  let latestNotif = null;

  if (action === "reset") {
    const first = tr.route[0];
    tr.currentIndex = 0;
    tr.isDelivered = false;
    tr.currentCity = first.city;
    tr.livePos = { lat: first.lat, lng: first.lng };
    tr.updatedAt = nowIso;
    tr.history = [
      {
        index: 0,
        city: first.city,
        hub: first.hub,
        title: first.stageTitle,
        desc: first.desc,
        lat: first.lat,
        lng: first.lng,
        timestamp: nowIso
      }
    ];
    latestNotif = {
      id: "NTF-" + Date.now(),
      type: "RESET",
      city: first.city,
      message: "Paket tiba di " + first.city + " (" + first.hub + ")",
      detail: "Status perjalanan direset kembali ke hub asal Tegal.",
      timestamp: nowIso
    };
    tr.notifications = [latestNotif];
    order.status = order.paidAt ? "LUNAS — SEDANG DIKEMAS" : "MENUNGGU PEMBAYARAN";
  } else if (action === "custom" && customPayload && customPayload.city) {
    const node = resolveDestinationNode(customPayload.city);
    const hub = String(customPayload.hub || node.hub).trim();
    const desc = String(customPayload.desc || ("Paket telah tiba di " + hub + ".")).trim();
    const prevCity = tr.currentCity;
    tr.currentCity = node.city;
    tr.livePos = { lat: node.lat, lng: node.lng };
    tr.updatedAt = nowIso;
    tr.isDelivered = Boolean(customPayload.delivered);

    tr.history.unshift({
      index: tr.currentIndex,
      city: node.city,
      hub,
      title: tr.isDelivered ? ("Paket Diterima di " + node.city) : ("Paket Tiba di " + node.city),
      desc,
      lat: node.lat,
      lng: node.lng,
      timestamp: nowIso
    });

    latestNotif = {
      id: "NTF-" + Date.now(),
      type: tr.isDelivered ? "DELIVERED" : "CITY_ARRIVAL",
      city: node.city,
      previousCity: prevCity,
      cityChanged: prevCity.toLowerCase() !== node.city.toLowerCase(),
      message: tr.isDelivered
        ? ("Paket tiba di alamat tujuan (" + node.city + ") — Pesanan Selesai")
        : ("Paket tiba di " + node.city + " — " + hub),
      detail: desc,
      timestamp: nowIso
    };
    tr.notifications.unshift(latestNotif);
    order.status = tr.isDelivered ? "TERKIRIM — DITERIMA" : ("DALAM PENGIRIMAN (" + node.city.toUpperCase() + ")");
  } else if (tr.currentIndex < tr.route.length - 1) {
    const prevCity = tr.currentCity;
    tr.currentIndex += 1;
    const stop = tr.route[tr.currentIndex];
    const isLast = tr.currentIndex === tr.route.length - 1;

    tr.currentCity = stop.city;
    tr.livePos = { lat: stop.lat, lng: stop.lng };
    tr.updatedAt = nowIso;
    tr.isDelivered = isLast;

    tr.history.unshift({
      index: tr.currentIndex,
      city: stop.city,
      hub: stop.hub,
      title: stop.stageTitle,
      desc: stop.desc,
      lat: stop.lat,
      lng: stop.lng,
      timestamp: nowIso
    });

    const cityChanged = prevCity.toLowerCase() !== stop.city.toLowerCase();
    const notifMsg = isLast
      ? "Paket tiba di alamat tujuan (" + stop.city + ") — Pesanan Selesai"
      : (cityChanged ? "Paket tiba di " + stop.city + " — " + stop.hub : "Update di " + stop.city + " — " + stop.hub);

    latestNotif = {
      id: "NTF-" + Date.now(),
      type: isLast ? "DELIVERED" : (cityChanged ? "CITY_ARRIVAL" : "HUB_UPDATE"),
      city: stop.city,
      previousCity: prevCity,
      cityChanged,
      message: notifMsg,
      detail: stop.desc,
      timestamp: nowIso
    };
    tr.notifications.unshift(latestNotif);
    order.status = isLast ? "TERKIRIM — DITERIMA" : ("DALAM PENGIRIMAN (" + stop.city.toUpperCase() + ")");
  }

  return latestNotif;
}

function broadcastTrackingUpdate(order, latestNotification) {
  const payload = JSON.stringify({
    type: "TRACKING_UPDATE",
    orderId: order.id,
    awb: order.tracking.awb,
    tracking: order.tracking,
    status: order.status,
    notification: latestNotification || null
  });

  for (const key of [order.id.toUpperCase(), order.tracking.awb.toUpperCase()]) {
    const set = sseClients.get(key);
    if (!set) continue;
    for (const clientRes of set) {
      try { clientRes.write(`data: ${payload}\n\n`); } catch (e) {}
    }
  }
}

function fetchBinderByte(apiKey, courier, awb) {
  return new Promise((resolve) => {
    if (!apiKey) return resolve(null);
    const url = `https://api.binderbyte.com/v1/track?api_key=${encodeURIComponent(apiKey)}&courier=${encodeURIComponent(courier)}&awb=${encodeURIComponent(awb)}`;
    https.get(url, (resp) => {
      let raw = "";
      resp.on("data", c => { raw += c; });
      resp.on("end", () => {
        try {
          const json = JSON.parse(raw);
          if (json && json.status === 200 && json.data) return resolve(json.data);
        } catch (e) {}
        resolve(null);
      });
    }).on("error", () => resolve(null));
  });
}

function generateInvoiceId() {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  const rand = Math.random().toString(36).substring(2, 6).toUpperCase();
  return `RND-${y}${m}${d}-${rand}`;
}

function generatePaymentCode(paymentMethod, phone) {
  const digits = String(phone || "08123456789").replace(/\D/g, "").slice(-10).padStart(10, "0");
  const id = (paymentMethod && paymentMethod.id) || "";
  if (id === "va-bca") return "88010" + digits;
  if (id === "va-mandiri") return "89022" + digits;
  if (id === "va-bni") return "82410" + digits;
  if (id === "ewallet-qris") return "QRIS-RND-" + Date.now().toString().slice(-8);
  return "PGW-RND-" + Date.now().toString().slice(-8);
}

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Referrer-Policy": "strict-origin-when-cross-origin"
};

function sendJson(res, status, payload, extraHeaders) {
  res.writeHead(status, Object.assign({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  }, SECURITY_HEADERS, extraHeaders || {}));
  res.end(JSON.stringify(payload));
}

function csvCell(val) {
  let s = String(val == null ? "" : val).replace(/\r?\n/g, " ");
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  if (s.includes('"') || s.includes(",") || s.includes(";")) {
    return '"' + s.replace(/"/g, '""') + '"';
  }
  return s;
}

function maskPhone(phone) {
  const s = String(phone || "").trim();
  if (s.length <= 6) return "***";
  return s.slice(0, 4) + "****" + s.slice(-3);
}

function maskName(name) {
  return String(name || "").split(/\s+/).map(w => w.length <= 1 ? w : (w[0] + "***")).join(" ");
}

function sanitizeTrackingOrder(order, isPrivileged) {
  if (isPrivileged) return order;
  return Object.assign({}, order, {
    customer: {
      name: maskName(order.customer && order.customer.name),
      whatsapp: maskPhone(order.customer && order.customer.whatsapp),
      city: (order.customer && order.customer.city) || "",
      country: (order.customer && order.customer.country) || "",
      address: "Alamat lengkap dilindungi (" + ((order.customer && order.customer.city) || "-") + ")"
    }
  });
}

function parseBody(req, maxBytes = 25 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", chunk => {
      raw += chunk;
      if (raw.length > maxBytes) {
        req.destroy();
        reject(new Error("Ukuran file terlalu besar (maks 15MB)."));
      }
    });
    req.on("end", () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch (e) {
        reject(new Error("Format JSON tidak valid."));
      }
    });
    req.on("error", reject);
  });
}

function findOrderByQuery(orders, query) {
  const q = String(query || "").trim().toUpperCase();
  if (!q) return null;
  return orders.find(o =>
    o.id.toUpperCase() === q ||
    (o.tracking && o.tracking.awb && o.tracking.awb.toUpperCase() === q)
  ) || null;
}

function slugify(text) {
  return String(text || "produk")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48) || ("produk-" + Date.now());
}

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css":  "text/css; charset=utf-8",
  ".js":   "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".xml":  "application/xml; charset=utf-8",
  ".txt":  "text/plain; charset=utf-8",
  ".svg":  "image/svg+xml",
  ".jpg":  "image/jpeg",
  ".jpeg": "image/jpeg",
  ".png":  "image/png",
  ".webp": "image/webp",
  ".ico":  "image/x-icon",
  ".pdf":  "application/pdf"
};

const initialEnv = readEnv();
const HOST = process.env.HOST || initialEnv.HOST || "0.0.0.0";
const PORT = Number(process.env.PORT || initialEnv.PORT) || 3000;

const SERVER_COURIER_RATES = {
  "jne-reg": 20000,
  "jnt-exp": 22000,
  "sicepat-best": 30000,
  "tegal-cod": 0,
  "intl-wa": 0
};

const server = http.createServer(async (req, res) => {
  try {
    const urlObj = new URL(req.url, `http://${req.headers.host || "localhost"}`);
    let pathname = decodeURIComponent(urlObj.pathname);

    // =========================================================
    // 1. PROTECTED ADMIN PAGE (/admin -> redirects to /account.html?redirect=admin)
    // =========================================================
    if (pathname === "/admin" || pathname === "/admin/" || pathname === "/admin.html") {
      const sess = getAdminSession(req);
      if (!sess) {
        res.writeHead(302, {
          "Location": "/account.html",
          "Cache-Control": "no-store"
        });
        return res.end();
      }
      const adminHtmlPath = path.join(PRIVATE_DIR, "admin.html");
      if (!fs.existsSync(adminHtmlPath)) {
        res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
        return res.end("Admin template missing.");
      }
      res.writeHead(200, Object.assign({
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store, private"
      }, SECURITY_HEADERS));
      return fs.createReadStream(adminHtmlPath).pipe(res);
    }

    // =========================================================
    // 1B. UNIFIED ACCOUNT AUTHENTICATION (/api/auth/*)
    //     - Admin login -> sets Admin cookie & redirects to /admin
    //     - Customer login/register -> sets Customer cookie & opens Account
    // =========================================================
    if (req.method === "POST" && pathname === "/api/auth/login") {
      const ip = req.socket.remoteAddress || "local";
      if (!checkRateLimit(ip)) {
        return sendJson(res, 429, { ok: false, error: "Terlalu banyak percobaan login. Tunggu 1 menit." });
      }
      const body = await parseBody(req);
      const identifier = String(body.identifier || body.username || body.email || "").trim();
      const password = String(body.password || "");
      if (!identifier || !password) {
        return sendJson(res, 400, { ok: false, error: "Masukkan Email dan Password." });
      }

      // 1) Check if credentials belong to the Admin account
      const admin = verifyAdminCredentials(identifier, password);
      if (admin) {
        const token = crypto.randomBytes(32).toString("hex");
        adminSessions.set(token, {
          username: admin.username,
          email: admin.email,
          expiresAt: Date.now() + SESSION_TTL_MS
        });
        saveSessionsToDisk();
        return sendJson(res, 200, {
          ok: true,
          role: "admin",
          redirect: "/admin",
          admin
        }, {
          "Set-Cookie": `${SESSION_COOKIE}=${token}; ${buildCookieFlags(req, SESSION_TTL_MS / 1000)}`
        });
      }

      // 2) Otherwise check Customer accounts
      const idLower = identifier.toLowerCase();
      const users = readUsers();
      const found = users.find(u => u.email.toLowerCase() === idLower);
      if (!found || !verifyPassword(password, found.salt, found.hash)) {
        recordFailedAttempt(ip);
        return sendJson(res, 401, { ok: false, error: "Email atau Password tidak sesuai." });
      }

      const uToken = crypto.randomBytes(32).toString("hex");
      userSessions.set(uToken, {
        userId: found.id,
        expiresAt: Date.now() + SESSION_TTL_MS
      });
      saveSessionsToDisk();

      return sendJson(res, 200, {
        ok: true,
        role: "customer",
        redirect: "/account.html",
        user: sanitizeUser(found)
      }, {
        "Set-Cookie": `${USER_COOKIE}=${uToken}; ${buildCookieFlags(req, SESSION_TTL_MS / 1000)}`
      });
    }

    if (req.method === "POST" && pathname === "/api/auth/register") {
      const ip = req.socket.remoteAddress || "local";
      if (!checkRateLimit(ip + ":reg", 6)) {
        return sendJson(res, 429, { ok: false, error: "Terlalu banyak percobaan pendaftaran. Coba lagi sebentar." });
      }
      recordAttempt(ip + ":reg");
      const body = await parseBody(req);
      const name = String(body.name || "").trim();
      const email = String(body.email || "").trim().toLowerCase();
      const whatsapp = String(body.whatsapp || "").trim();
      const password = String(body.password || "");

      if (name.length < 2) {
        return sendJson(res, 400, { ok: false, error: "Masukkan nama lengkap minimal 2 karakter." });
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return sendJson(res, 400, { ok: false, error: "Masukkan format alamat email yang valid." });
      }
      if (password.length < 6) {
        return sendJson(res, 400, { ok: false, error: "Password minimal 6 karakter." });
      }

      const adminRec = ensureAdminAuthRecord();
      const env = readEnv();
      if (
        email === String(adminRec.email || "").toLowerCase() ||
        email === String(env.ADMIN_EMAIL || "").toLowerCase()
      ) {
        return sendJson(res, 409, { ok: false, error: "Email sudah terdaftar. Silakan masuk menggunakan form Masuk." });
      }

      const users = readUsers();
      if (users.some(u => u.email.toLowerCase() === email)) {
        return sendJson(res, 409, { ok: false, error: "Email sudah terdaftar. Silakan masuk menggunakan form Login." });
      }

      const { salt, hash } = hashPassword(password);
      const newUser = {
        id: "USR-" + Date.now().toString(36).toUpperCase(),
        name,
        email,
        whatsapp,
        city: "",
        address: "",
        salt,
        hash,
        createdAt: new Date().toISOString()
      };
      users.unshift(newUser);
      writeUsers(users);

      const uToken = crypto.randomBytes(32).toString("hex");
      userSessions.set(uToken, {
        userId: newUser.id,
        expiresAt: Date.now() + SESSION_TTL_MS
      });
      saveSessionsToDisk();

      return sendJson(res, 201, {
        ok: true,
        role: "customer",
        user: sanitizeUser(newUser)
      }, {
        "Set-Cookie": `${USER_COOKIE}=${uToken}; ${buildCookieFlags(req, SESSION_TTL_MS / 1000)}`
      });
    }

    if (req.method === "GET" && pathname === "/api/auth/me") {
      const adminSess = getAdminSession(req);
      const userSess = getUserSession(req);

      if (adminSess) {
        return sendJson(res, 200, {
          ok: true,
          authenticated: true,
          panelUrl: "/admin"
        });
      }

      if (userSess) {
        const u = userSess.user;
        const uPhone = normalizePhoneDigits(u.whatsapp);
        const myOrders = readOrders().filter(o => {
          if (o.userId && o.userId === u.id) return true;
          if (o.customerEmail && o.customerEmail.toLowerCase() === u.email.toLowerCase()) return true;
          if (uPhone && uPhone.length >= 9 && normalizePhoneDigits(o.customer && o.customer.whatsapp) === uPhone) return true;
          return false;
        });

        return sendJson(res, 200, {
          ok: true,
          authenticated: true,
          role: "customer",
          user: sanitizeUser(u),
          orders: myOrders
        });
      }

      return sendJson(res, 200, { ok: true, authenticated: false, role: null });
    }

    if (req.method === "PUT" && pathname === "/api/auth/profile") {
      const userSess = getUserSession(req);
      if (!userSess) return sendJson(res, 401, { ok: false, error: "Silakan login terlebih dahulu." });

      const body = await parseBody(req);
      const users = readUsers();
      const idx = users.findIndex(x => x.id === userSess.user.id);
      if (idx === -1) return sendJson(res, 404, { ok: false, error: "Akun tidak ditemukan." });

      if (body.name != null && String(body.name).trim()) users[idx].name = String(body.name).trim();
      if (body.whatsapp != null) users[idx].whatsapp = String(body.whatsapp).trim();
      if (body.city != null) users[idx].city = String(body.city).trim();
      if (body.address != null) users[idx].address = String(body.address).trim();
      writeUsers(users);

      return sendJson(res, 200, { ok: true, user: sanitizeUser(users[idx]) });
    }

    if (req.method === "POST" && pathname === "/api/auth/logout") {
      const adminSess = getAdminSession(req);
      const userSess = getUserSession(req);
      if (adminSess) adminSessions.delete(adminSess.token);
      if (userSess) userSessions.delete(userSess.token);
      saveSessionsToDisk();
      return sendJson(res, 200, { ok: true }, {
        "Set-Cookie": [
          `${SESSION_COOKIE}=; ${buildCookieFlags(req, 0)}`,
          `${USER_COOKIE}=; ${buildCookieFlags(req, 0)}`
        ]
      });
    }

    // Gate ALL /api/admin/* endpoints strictly to logged-in Admin account
    if (pathname.startsWith("/api/admin/")) {
      const sess = getAdminSession(req);
      if (!sess) {
        return sendJson(res, 401, { ok: false, error: "Akses ditolak. Silakan login menggunakan akun Admin." });
      }

      if (req.method === "GET" && pathname === "/api/admin/me") {
        return sendJson(res, 200, { ok: true, authenticated: true, admin: { username: sess.username, email: sess.email } });
      }

      // GET /api/admin/stats
      if (req.method === "GET" && pathname === "/api/admin/stats") {
        const orders = readOrders();
        const products = readProducts();
        let paidRevenue = 0;
        let pendingCount = 0;
        let shippingCount = 0;
        let deliveredCount = 0;

        for (const o of orders) {
          const st = String(o.status || "").toUpperCase();
          const isPaid = Boolean(o.paidAt) || st.includes("LUNAS") || st.includes("PENGIRIMAN") || st.includes("TERKIRIM");
          if (isPaid && !st.includes("BATAL")) paidRevenue += Number(o.total) || 0;
          if (st.includes("MENUNGGU")) pendingCount += 1;
          else if (st.includes("PENGIRIMAN") || st.includes("DIKEMAS")) shippingCount += 1;
          else if (st.includes("TERKIRIM")) deliveredCount += 1;
        }

        return sendJson(res, 200, {
          ok: true,
          stats: {
            paidRevenue,
            totalOrders: orders.length,
            pendingCount,
            shippingCount,
            deliveredCount,
            totalProducts: products.length
          }
        });
      }

      // GET /api/admin/products
      if (req.method === "GET" && pathname === "/api/admin/products") {
        return sendJson(res, 200, { ok: true, products: readProducts() });
      }

      // POST /api/admin/upload (Upload product, lookbook, or logo image as base64 data URL)
      if (req.method === "POST" && pathname === "/api/admin/upload") {
        const body = await parseBody(req);
        const dataUrl = String(body.dataUrl || "");
        const match = dataUrl.match(/^data:image\/(jpeg|jpg|png|webp|svg\+xml);base64,([A-Za-z0-9+/=]+)$/);
        if (!match) {
          return sendJson(res, 400, { ok: false, error: "Format gambar harus JPG, PNG, WEBP, atau SVG." });
        }
        const ext = match[1] === "jpeg" ? "jpg" : (match[1] === "svg+xml" ? "svg" : match[1]);
        let buf = Buffer.from(match[2], "base64");
        if (buf.length > 15 * 1024 * 1024) {
          return sendJson(res, 400, { ok: false, error: "Ukuran foto maksimal 15MB." });
        }
        if (ext === "svg") {
          const sanitized = buf.toString("utf8")
            .replace(/<script[\s\S]*?<\/script>/gi, "")
            .replace(/\son\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, "");
          buf = Buffer.from(sanitized, "utf8");
        }
        const folder = body.folder === "lifestyle" ? "lifestyle" : "products";
        const targetDir = folder === "lifestyle" ? LIFESTYLE_IMG_DIR : PRODUCTS_IMG_DIR;
        const base = slugify(path.basename(String(body.filename || "gambar"), path.extname(String(body.filename || ""))));
        const finalName = `${base}-${Date.now().toString().slice(-5)}.${ext}`;
        if (!fs.existsSync(targetDir)) fs.mkdirSync(targetDir, { recursive: true });
        fs.writeFileSync(path.join(targetDir, finalName), buf);
        return sendJson(res, 201, { ok: true, imagePath: `assets/img/${folder}/${finalName}` });
      }

      // POST /api/admin/products (Create product)
      if (req.method === "POST" && pathname === "/api/admin/products") {
        const body = await parseBody(req);
        const name = String(body.name || "").trim();
        const price = Math.max(0, Math.round(Number(body.price) || 0));
        if (!name || !price) {
          return sendJson(res, 400, { ok: false, error: "Nama produk dan harga wajib diisi." });
        }
        const products = readProducts();
        let id = slugify(body.id || (name + "-" + (body.color || "")));
        if (products.some(p => p.id === id)) id = id + "-" + Date.now().toString().slice(-4);

        const cat = String(body.category || "kaos").toLowerCase();
        const sizes = Array.isArray(body.sizes) && body.sizes.length ? body.sizes : ["S", "M", "L", "XL"];
        const sizeType = cat === "celana" ? "pants" : ((cat === "topi" || cat === "beanie" || cat === "aksesoris") ? "onesize" : (cat === "kaos" ? "tops" : "outer"));

        const gallery = Array.isArray(body.gallery)
          ? body.gallery.map(g => String(g || "").trim()).filter(Boolean).slice(0, 6)
          : [];
        if (body.image && String(body.image).trim() && !gallery.includes(String(body.image).trim())) {
          gallery.unshift(String(body.image).trim());
        }
        if (gallery.length === 0) gallery.push("assets/img/placeholder-product.svg");

        const newProduct = normalizeProductStock({
          id,
          name,
          category: cat === "beanie" ? "topi" : cat,
          categoryLabel: CATEGORY_LABELS[cat] || "Kaos",
          price,
          color: String(body.color || "Hitam").trim(),
          swatch: String(body.swatch || "#111111").trim(),
          group: String(body.group || "").trim(),
          isNew: Boolean(body.isNew),
          featured: body.featured !== false,
          badge: body.isNew ? "Terbaru" : "",
          image: gallery[0],
          gallery,
          sizes,
          stock: body.stock && typeof body.stock === "object" ? body.stock : undefined,
          soldOutSizes: Array.isArray(body.soldOutSizes) ? body.soldOutSizes : [],
          description: String(body.description || "").trim(),
          specs: Array.isArray(body.specs) && body.specs.length ? body.specs : ["Material heavyweight berkualitas tinggi"],
          sizeType
        });

        products.unshift(newProduct);
        writeProducts(products);
        return sendJson(res, 201, { ok: true, product: newProduct });
      }

      // PUT /api/admin/products/:id (Update product)
      if (req.method === "PUT" && pathname.startsWith("/api/admin/products/")) {
        const id = pathname.slice("/api/admin/products/".length).trim();
        const body = await parseBody(req);
        const products = readProducts();
        const idx = products.findIndex(p => p.id === id);
        if (idx === -1) return sendJson(res, 404, { ok: false, error: "Produk tidak ditemukan." });

        const prev = products[idx];
        const cat = String(body.category || prev.category).toLowerCase();
        const sizes = Array.isArray(body.sizes) && body.sizes.length ? body.sizes : prev.sizes;

        let nextGallery = Array.isArray(body.gallery)
          ? body.gallery.map(g => String(g || "").trim()).filter(Boolean).slice(0, 6)
          : (Array.isArray(prev.gallery) ? prev.gallery.slice() : [prev.image]);
        if (body.image && String(body.image).trim() && !nextGallery.includes(String(body.image).trim())) {
          nextGallery.unshift(String(body.image).trim());
        }
        if (nextGallery.length === 0) nextGallery = ["assets/img/placeholder-product.svg"];

        products[idx] = normalizeProductStock(Object.assign({}, prev, {
          name: body.name != null ? String(body.name).trim() : prev.name,
          category: cat === "beanie" ? "topi" : cat,
          categoryLabel: CATEGORY_LABELS[cat] || prev.categoryLabel,
          price: body.price != null ? Math.max(0, Math.round(Number(body.price) || 0)) : prev.price,
          color: body.color != null ? String(body.color).trim() : prev.color,
          group: body.group != null ? String(body.group).trim() : prev.group,
          isNew: body.isNew != null ? Boolean(body.isNew) : prev.isNew,
          featured: body.featured != null ? Boolean(body.featured) : prev.featured,
          image: nextGallery[0],
          gallery: nextGallery,
          sizes,
          stock: body.stock && typeof body.stock === "object" ? body.stock : prev.stock,
          soldOutSizes: Array.isArray(body.soldOutSizes) ? body.soldOutSizes : prev.soldOutSizes,
          description: body.description != null ? String(body.description).trim() : prev.description,
          specs: Array.isArray(body.specs) && body.specs.length ? body.specs : prev.specs
        }));

        writeProducts(products);
        return sendJson(res, 200, { ok: true, product: products[idx] });
      }

      // DELETE /api/admin/products/:id
      if (req.method === "DELETE" && pathname.startsWith("/api/admin/products/")) {
        const id = pathname.slice("/api/admin/products/".length).trim();
        const products = readProducts();
        const next = products.filter(p => p.id !== id);
        if (next.length === products.length) {
          return sendJson(res, 404, { ok: false, error: "Produk tidak ditemukan." });
        }
        writeProducts(next);
        return sendJson(res, 200, { ok: true });
      }

      // GET /api/admin/orders/export.csv
      if (req.method === "GET" && pathname === "/api/admin/orders/export.csv") {
        const orders = readOrders();
        const header = [
          "Order ID", "Tanggal", "Status", "Channel", "Nama Penerima",
          "WhatsApp", "Kota/Tujuan", "Negara", "Alamat", "Kurir",
          "No Resi", "Posisi Paket", "Item Pesanan", "Subtotal",
          "Ongkir", "Total", "Metode Bayar", "Catatan"
        ];
        const rows = orders.map(o => {
          const itemStr = (o.items || []).map(it => `${it.name} (${it.size}) x${it.qty}`).join(" | ");
          return [
            o.id,
            o.createdAt,
            o.status,
            o.channel || "",
            o.customer && o.customer.name,
            o.customer && o.customer.whatsapp,
            o.customer && o.customer.city,
            (o.customer && o.customer.country) || "Indonesia",
            o.customer && o.customer.address,
            o.shipping && o.shipping.label,
            o.tracking && o.tracking.awb,
            o.tracking && o.tracking.currentCity,
            itemStr,
            o.subtotal,
            o.shippingCost,
            o.total,
            o.payment && o.payment.name,
            o.customer && o.customer.notes
          ].map(csvCell).join(",");
        });
        const csvContent = "\uFEFF" + [header.map(csvCell).join(","), ...rows].join("\r\n");
        const dateTag = new Date().toISOString().slice(0, 10);
        res.writeHead(200, Object.assign({
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": `attachment; filename="rotndirt-orders-${dateTag}.csv"`,
          "Cache-Control": "no-store"
        }, SECURITY_HEADERS));
        return res.end(csvContent);
      }

      // GET /api/admin/backup
      if (req.method === "GET" && pathname === "/api/admin/backup") {
        const dateTag = new Date().toISOString().slice(0, 10);
        const env = readEnv();
        const backupPayload = {
          exportedAt: new Date().toISOString(),
          storeName: env.STORE_NAME || "Rot n Dirt",
          products: readProducts(),
          orders: readOrders(),
          siteMedia: readSiteMedia()
        };
        res.writeHead(200, Object.assign({
          "Content-Type": "application/json; charset=utf-8",
          "Content-Disposition": `attachment; filename="rotndirt-backup-${dateTag}.json"`,
          "Cache-Control": "no-store"
        }, SECURITY_HEADERS));
        return res.end(JSON.stringify(backupPayload, null, 2));
      }

      // GET /api/admin/orders
      if (req.method === "GET" && pathname === "/api/admin/orders") {
        return sendJson(res, 200, { ok: true, orders: readOrders() });
      }

      // PATCH /api/admin/orders/:id (Update status, AWB resi, or push live city movement)
      if (req.method === "PATCH" && pathname.startsWith("/api/admin/orders/")) {
        const id = pathname.slice("/api/admin/orders/".length).trim();
        const body = await parseBody(req);
        const orders = readOrders();
        const order = orders.find(o => o.id === id);
        if (!order) return sendJson(res, 404, { ok: false, error: "Pesanan tidak ditemukan." });

        let latestNotif = null;

        if (body.awb && order.tracking) {
          order.tracking.awb = String(body.awb).trim().toUpperCase();
        }
        if (body.status) {
          order.status = String(body.status).trim();
          if (order.status.toUpperCase().includes("LUNAS") && !order.paidAt) {
            order.paidAt = new Date().toISOString();
          }
        }
        if (body.trackingAction) {
          latestNotif = advanceOrderTracking(order, body.trackingAction, body.customStop || null);
        }

        writeOrders(orders);
        broadcastTrackingUpdate(order, latestNotif);
        return sendJson(res, 200, { ok: true, order, notification: latestNotif });
      }

      // DELETE /api/admin/orders/:id
      if (req.method === "DELETE" && pathname.startsWith("/api/admin/orders/")) {
        const id = pathname.slice("/api/admin/orders/".length).trim();
        const orders = readOrders();
        const next = orders.filter(o => o.id !== id);
        writeOrders(next);
        return sendJson(res, 200, { ok: true });
      }

      // GET /api/admin/site-media
      if (req.method === "GET" && pathname === "/api/admin/site-media") {
        return sendJson(res, 200, { ok: true, media: readSiteMedia(), defaults: DEFAULT_SITE_MEDIA });
      }

      // PUT /api/admin/site-media
      if (req.method === "PUT" && pathname === "/api/admin/site-media") {
        const body = await parseBody(req);
        const current = readSiteMedia();
        const next = {
          logo: String(body.logo || current.logo).trim(),
          heroImage: String(body.heroImage || current.heroImage).trim(),
          heroCaption: body.heroCaption != null ? String(body.heroCaption).trim() : current.heroCaption,
          heroLinkText: body.heroLinkText != null ? String(body.heroLinkText).trim() : current.heroLinkText,
          heroLink: body.heroLink != null ? String(body.heroLink).trim() : current.heroLink,
          spotlightImage: String(body.spotlightImage || current.spotlightImage).trim(),
          spotlightCaption: body.spotlightCaption != null ? String(body.spotlightCaption).trim() : current.spotlightCaption,
          spotlightLinkText: body.spotlightLinkText != null ? String(body.spotlightLinkText).trim() : current.spotlightLinkText,
          spotlightLink: body.spotlightLink != null ? String(body.spotlightLink).trim() : current.spotlightLink,
          spotlightAutoProduct: body.spotlightAutoProduct != null ? Boolean(body.spotlightAutoProduct) : current.spotlightAutoProduct,
          aboutImage: String(body.aboutImage || current.aboutImage).trim(),
          aboutCaption: body.aboutCaption != null ? String(body.aboutCaption).trim() : current.aboutCaption,
          aboutLinkText: body.aboutLinkText != null ? String(body.aboutLinkText).trim() : current.aboutLinkText,
          qrisImage: body.qrisImage != null ? String(body.qrisImage).trim() : (current.qrisImage || "")
        };
        const saved = writeSiteMedia(next);
        return sendJson(res, 200, { ok: true, media: saved });
      }

      // POST /api/admin/site-media/reset
      if (req.method === "POST" && pathname === "/api/admin/site-media/reset") {
        const body = await parseBody(req);
        const slot = String((body && body.slot) || "all");
        const current = readSiteMedia();
        let next = Object.assign({}, current);
        if (slot === "hero") {
          next.heroImage = DEFAULT_SITE_MEDIA.heroImage;
          next.heroCaption = DEFAULT_SITE_MEDIA.heroCaption;
          next.heroLinkText = DEFAULT_SITE_MEDIA.heroLinkText;
          next.heroLink = DEFAULT_SITE_MEDIA.heroLink;
        } else if (slot === "spotlight") {
          next.spotlightImage = DEFAULT_SITE_MEDIA.spotlightImage;
          next.spotlightCaption = DEFAULT_SITE_MEDIA.spotlightCaption;
          next.spotlightLinkText = DEFAULT_SITE_MEDIA.spotlightLinkText;
          next.spotlightLink = DEFAULT_SITE_MEDIA.spotlightLink;
          next.spotlightAutoProduct = DEFAULT_SITE_MEDIA.spotlightAutoProduct;
        } else if (slot === "about") {
          next.aboutImage = DEFAULT_SITE_MEDIA.aboutImage;
          next.aboutCaption = DEFAULT_SITE_MEDIA.aboutCaption;
          next.aboutLinkText = DEFAULT_SITE_MEDIA.aboutLinkText;
        } else if (slot === "logo") {
          next.logo = DEFAULT_SITE_MEDIA.logo;
        } else if (slot === "qris") {
          next.qrisImage = "";
        } else {
          next = Object.assign({}, DEFAULT_SITE_MEDIA);
        }
        const saved = writeSiteMedia(next);
        return sendJson(res, 200, { ok: true, media: saved });
      }

      // GET /api/admin/settings
      if (req.method === "GET" && pathname === "/api/admin/settings") {
        const env = readEnv();
        const rec = ensureAdminAuthRecord();
        const isDefaultPw = !rec.customPasswordSet && (!env.ADMIN_PASSWORD || env.ADMIN_PASSWORD === "rotndirt2026");
        return sendJson(res, 200, {
          ok: true,
          settings: {
            storeName: env.STORE_NAME || "Rot n Dirt",
            whatsappNumber: env.WHATSAPP_NUMBER || "6281234567890",
            contactEmail: env.CONTACT_EMAIL || "seanse857@gmail.com",
            bankName: env.BANK_NAME || "BCA",
            bankAccountNumber: env.BANK_ACCOUNT_NUMBER || "",
            bankAccountHolder: env.BANK_ACCOUNT_HOLDER || "Rot n Dirt Studio",
            binderbyteApiKey: env.BINDERBYTE_API_KEY || "",
            adminUsername: rec.username,
            adminEmail: rec.email,
            readiness: {
              waConfigured: Boolean(env.WHATSAPP_NUMBER && env.WHATSAPP_NUMBER !== "6281234567890"),
              bankConfigured: Boolean(env.BANK_ACCOUNT_NUMBER && env.BANK_ACCOUNT_NUMBER.trim()),
              adminPasswordChanged: !isDefaultPw,
              hasProducts: readProducts().length > 0
            }
          }
        });
      }

      // PUT /api/admin/settings
      if (req.method === "PUT" && pathname === "/api/admin/settings") {
        const body = await parseBody(req);
        updateEnvKeys({
          STORE_NAME: String(body.storeName || "Rot n Dirt").trim(),
          WHATSAPP_NUMBER: String(body.whatsappNumber || "6281234567890").replace(/\D/g, ""),
          CONTACT_EMAIL: String(body.contactEmail || "seanse857@gmail.com").trim(),
          BANK_NAME: String(body.bankName || "BCA").trim(),
          BANK_ACCOUNT_NUMBER: String(body.bankAccountNumber || "").trim(),
          BANK_ACCOUNT_HOLDER: String(body.bankAccountHolder || "Rot n Dirt Studio").trim(),
          BINDERBYTE_API_KEY: String(body.binderbyteApiKey || "").trim()
        });
        return sendJson(res, 200, { ok: true });
      }

      // PUT /api/admin/password (Change Admin Username/Email & Password)
      if (req.method === "PUT" && pathname === "/api/admin/password") {
        const body = await parseBody(req);
        const rec = ensureAdminAuthRecord();
        const currentOk = verifyAdminCredentials(rec.username, body.currentPassword) || verifyAdminCredentials(rec.email, body.currentPassword);
        if (!currentOk) {
          return sendJson(res, 400, { ok: false, error: "Password saat ini tidak sesuai." });
        }
        const nextPw = String(body.newPassword || "");
        if (nextPw.length < 6) {
          return sendJson(res, 400, { ok: false, error: "Password baru minimal 6 karakter." });
        }
        const nextUser = String(body.username || rec.username).trim() || rec.username;
        const nextEmail = String(body.email || rec.email).trim() || rec.email;
        const { salt, hash } = hashPassword(nextPw);
        const updated = {
          username: nextUser,
          email: nextEmail,
          salt,
          hash,
          customPasswordSet: true,
          updatedAt: new Date().toISOString()
        };
        fs.writeFileSync(ADMIN_AUTH_FILE, JSON.stringify(updated, null, 2) + "\n", "utf8");
        updateEnvKeys({ ADMIN_USERNAME: nextUser, ADMIN_EMAIL: nextEmail, ADMIN_PASSWORD: nextPw });
        return sendJson(res, 200, { ok: true, admin: { username: nextUser, email: nextEmail } });
      }

      return sendJson(res, 404, { ok: false, error: "Admin endpoint tidak ditemukan." });
    }

    // =========================================================
    // 2. PUBLIC STOREFRONT APIS
    // =========================================================
    if (req.method === "GET" && pathname === "/api/config") {
      const env = readEnv();
      const siteMedia = readSiteMedia();
      return sendJson(res, 200, {
        whatsappNumber: String(env.WHATSAPP_NUMBER || "6281234567890").replace(/\D/g, ""),
        storeName: env.STORE_NAME || "Rot n Dirt",
        contactEmail: env.CONTACT_EMAIL || "seanse857@gmail.com",
        hasExternalTrackingApi: Boolean(env.BINDERBYTE_API_KEY),
        paymentConfig: {
          bankName: env.BANK_NAME || "BCA",
          accountNumber: env.BANK_ACCOUNT_NUMBER || "",
          accountHolder: env.BANK_ACCOUNT_HOLDER || (env.STORE_NAME || "Rot n Dirt Studio"),
          qrisImage: siteMedia.qrisImage || ""
        }
      });
    }

    if (req.method === "GET" && pathname === "/api/products") {
      return sendJson(res, 200, { ok: true, categories: DEFAULT_CATEGORIES, products: readProducts() });
    }

    // Dynamic products.js & site-media served straight from JSON so Admin edits appear instantly
    if (req.method === "GET" && pathname === "/assets/js/products.js") {
      const products = readProducts();
      const media = readSiteMedia();
      const jsBody =
        "window.RND_CATEGORIES = " + JSON.stringify(DEFAULT_CATEGORIES) + ";\n" +
        "window.RND_PRODUCTS = " + JSON.stringify(products) + ";\n" +
        "window.RND_MEDIA = " + JSON.stringify(media) + ";\n";
      res.writeHead(200, {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "Pragma": "no-cache"
      });
      return res.end(jsBody);
    }

    if (req.method === "GET" && pathname === "/api/tracking/stream") {
      const key = String(urlObj.searchParams.get("id") || "").trim().toUpperCase();
      if (!key) return sendJson(res, 400, { ok: false, error: "Missing id parameter" });

      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        "Connection": "keep-alive"
      });
      res.write(`data: ${JSON.stringify({ type: "CONNECTED", key })}\n\n`);

      if (!sseClients.has(key)) sseClients.set(key, new Set());
      sseClients.get(key).add(res);

      const keepAlive = setInterval(() => {
        try { res.write(": ping\n\n"); } catch (e) {}
      }, 20000);

      req.on("close", () => {
        clearInterval(keepAlive);
        const set = sseClients.get(key);
        if (set) {
          set.delete(res);
          if (set.size === 0) sseClients.delete(key);
        }
      });
      return;
    }

    if (req.method === "GET" && pathname === "/api/tracking") {
      const adminSess = getAdminSession(req);
      const userSess = getUserSession(req);
      const orders = readOrders();
      let list = [];
      if (adminSess) {
        list = orders.slice(0, 8);
      } else if (userSess) {
        const u = userSess.user;
        const uPhone = normalizePhoneDigits(u.whatsapp);
        list = orders.filter(o => {
          if (o.userId && o.userId === u.id) return true;
          if (o.customerEmail && o.customerEmail.toLowerCase() === u.email.toLowerCase()) return true;
          if (uPhone && uPhone.length >= 9 && normalizePhoneDigits(o.customer && o.customer.whatsapp) === uPhone) return true;
          return false;
        }).slice(0, 8);
      }
      const summary = list.map(o => ({
        id: o.id,
        awb: o.tracking.awb,
        city: o.customer.city,
        currentCity: o.tracking.currentCity,
        courierName: o.tracking.courierName,
        isDelivered: o.tracking.isDelivered,
        status: o.status
      }));
      return sendJson(res, 200, { ok: true, orders: summary });
    }

    if (req.method === "POST" && pathname.startsWith("/api/tracking/") && pathname.endsWith("/advance")) {
      const adminSess = getAdminSession(req);
      if (!adminSess) {
        return sendJson(res, 401, { ok: false, error: "Akses ditolak. Update posisi kurir hanya tersedia melalui akun Admin." });
      }
      const rawKey = pathname.slice("/api/tracking/".length, -"/advance".length).trim();
      const body = await parseBody(req);
      const orders = readOrders();
      const order = findOrderByQuery(orders, rawKey);
      if (!order) return sendJson(res, 404, { ok: false, error: "Pesanan atau resi tidak ditemukan." });

      const latestNotif = advanceOrderTracking(order, (body && body.action) || "advance", null);
      writeOrders(orders);
      broadcastTrackingUpdate(order, latestNotif);
      return sendJson(res, 200, { ok: true, order, notification: latestNotif });
    }

    if (req.method === "GET" && pathname.startsWith("/api/tracking/")) {
      const query = pathname.slice("/api/tracking/".length).trim();
      const orders = readOrders();
      const order = findOrderByQuery(orders, query);
      if (!order) return sendJson(res, 404, { ok: false, error: "Nomor Invoice atau Resi tidak ditemukan." });

      const env = readEnv();
      if (env.BINDERBYTE_API_KEY && order.tracking && order.tracking.awb) {
        const ext = await fetchBinderByte(env.BINDERBYTE_API_KEY, order.tracking.courierCode, order.tracking.awb);
        if (ext && Array.isArray(ext.history) && ext.history.length > 0) {
          order.tracking.externalRaw = ext.summary || null;
        }
      }
      const adminSess = getAdminSession(req);
      const userSess = getUserSession(req);
      const isPrivileged = Boolean(adminSess) || Boolean(userSess && order.userId && order.userId === userSess.user.id);
      return sendJson(res, 200, {
        ok: true,
        order: sanitizeTrackingOrder(order, isPrivileged),
        mode: env.BINDERBYTE_API_KEY ? "LIVE_API" : "LIVE_GPS_TRACKING"
      });
    }

    if (req.method === "POST" && pathname === "/api/orders") {
      const ip = req.socket.remoteAddress || "local";
      if (!checkRateLimit(ip + ":ord", 12)) {
        return sendJson(res, 429, { ok: false, error: "Terlalu banyak permintaan pesanan. Tunggu sebentar." });
      }
      recordAttempt(ip + ":ord");

      const body = await parseBody(req);
      if (!body.customer || !body.customer.name || !body.customer.whatsapp || !body.customer.city || !body.customer.address) {
        return sendJson(res, 400, { ok: false, error: "Data alamat pengiriman belum lengkap." });
      }
      if (!Array.isArray(body.items) || body.items.length === 0) {
        return sendJson(res, 400, { ok: false, error: "Keranjang pesanan kosong." });
      }

      // Verify stock & compute trusted server-side item prices
      const catalogProducts = readProducts();
      const trustedItems = [];
      let stockChanged = false;
      for (const item of body.items) {
        const prodIdx = catalogProducts.findIndex(p => p.id === item.id);
        const prod = prodIdx !== -1 ? catalogProducts[prodIdx] : null;
        const reqSz = String(item.size || (prod && prod.sizes && prod.sizes[0]) || "Satu Ukuran");
        const reqQty = Math.max(1, Math.min(99, Math.floor(Number(item.qty) || 1)));
        if (prod) {
          const avail = Number(prod.stock && prod.stock[reqSz]);
          if (!Number.isNaN(avail) && avail < reqQty) {
            return sendJson(res, 400, {
              ok: false,
              error: avail <= 0
                ? `Maaf, stok ${prod.name} (${reqSz}) sudah habis.`
                : `Stok ${prod.name} (${reqSz}) hanya tersisa ${avail} pcs.`
            });
          }
        }
        trustedItems.push({
          id: prod ? prod.id : String(item.id || ""),
          name: prod ? prod.name : String(item.name || "Produk"),
          color: prod ? (prod.color || "") : String(item.color || ""),
          size: reqSz,
          qty: reqQty,
          price: prod ? Number(prod.price) : Math.max(0, Number(item.price) || 0),
          image: prod ? (prod.image || "") : String(item.image || "")
        });
      }
      for (const it of trustedItems) {
        const prodIdx = catalogProducts.findIndex(p => p.id === it.id);
        if (prodIdx === -1) continue;
        const prod = catalogProducts[prodIdx];
        if (prod.stock && prod.stock[it.size] != null) {
          prod.stock[it.size] = Math.max(0, Number(prod.stock[it.size]) - it.qty);
          catalogProducts[prodIdx] = normalizeProductStock(prod);
          stockChanged = true;
        }
      }
      if (stockChanged) writeProducts(catalogProducts);

      const channel = body.channel === "WHATSAPP_TEGAL"
        ? "WHATSAPP_TEGAL"
        : (body.channel === "INTERNATIONAL_WA" ? "INTERNATIONAL_WA" : "GATEWAY");
      const subtotal = trustedItems.reduce((sum, it) => sum + it.price * it.qty, 0);
      const rawShipId = String((body.shipping && body.shipping.id) || "").trim();
      const shippingCost = Object.prototype.hasOwnProperty.call(SERVER_COURIER_RATES, rawShipId)
        ? SERVER_COURIER_RATES[rawShipId]
        : (channel === "GATEWAY" ? 20000 : 0);
      const total = subtotal + shippingCost;
      const createdAt = new Date().toISOString();
      const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

      let initialStatus = "MENUNGGU PEMBAYARAN";
      if (channel === "WHATSAPP_TEGAL") initialStatus = "MENUNGGU KONFIRMASI WHATSAPP";
      else if (channel === "INTERNATIONAL_WA") initialStatus = "MENUNGGU KONFIRMASI ONGKIR INTERNASIONAL";

      const activeUserSess = getUserSession(req);
      const order = {
        id: generateInvoiceId(),
        userId: activeUserSess ? activeUserSess.user.id : null,
        customerEmail: activeUserSess ? activeUserSess.user.email : null,
        createdAt,
        expiresAt,
        channel,
        status: initialStatus,
        customer: {
          name: String(body.customer.name).trim(),
          whatsapp: String(body.customer.whatsapp).trim(),
          city: String(body.customer.city).trim(),
          country: String(body.customer.country || (channel === "INTERNATIONAL_WA" ? "International" : "Indonesia")).trim(),
          address: String(body.customer.address).trim(),
          notes: String(body.customer.notes || "").trim()
        },
        shipping: {
          id: rawShipId || "regular",
          label: (body.shipping && body.shipping.label) || "Kurir Reguler",
          eta: (body.shipping && body.shipping.eta) || "-",
          cost: shippingCost
        },
        payment: {
          id: (body.payment && body.payment.id) || "va-bca",
          group: (body.payment && body.payment.group) || "Transfer Bank Virtual Account",
          name: (body.payment && body.payment.name) || "BCA Virtual Account",
          paymentCode: generatePaymentCode(body.payment, body.customer.whatsapp)
        },
        items: trustedItems,
        subtotal,
        shippingCost,
        total
      };

      ensureOrderTracking(order);
      const orders = readOrders();
      orders.unshift(order);
      writeOrders(orders);
      return sendJson(res, 201, { ok: true, order });
    }

    if (req.method === "GET" && pathname.startsWith("/api/orders/")) {
      const id = pathname.slice("/api/orders/".length).trim();
      const order = readOrders().find(o => o.id === id);
      if (!order) return sendJson(res, 404, { ok: false, error: "Pesanan tidak ditemukan." });
      return sendJson(res, 200, { ok: true, order });
    }

    if (req.method === "PATCH" && pathname.startsWith("/api/orders/")) {
      const adminSess = getAdminSession(req);
      if (!adminSess) {
        return sendJson(res, 401, { ok: false, error: "Akses ditolak. Konfirmasi pembayaran hanya dilakukan oleh Admin." });
      }
      const id = pathname.slice("/api/orders/".length).trim();
      const body = await parseBody(req);
      const orders = readOrders();
      const idx = orders.findIndex(o => o.id === id);
      if (idx === -1) return sendJson(res, 404, { ok: false, error: "Pesanan tidak ditemukan." });
      if (body.status) {
        orders[idx].status = String(body.status);
        if (orders[idx].status.toUpperCase().includes("LUNAS")) {
          orders[idx].paidAt = new Date().toISOString();
        }
      }
      writeOrders(orders);
      return sendJson(res, 200, { ok: true, order: orders[idx] });
    }

    if (pathname.startsWith("/api/")) {
      return sendJson(res, 404, { ok: false, error: "API endpoint tidak ditemukan." });
    }

    // Dynamic Sitemap XML for SEO
    if (req.method === "GET" && pathname === "/sitemap.xml") {
      const scheme = isHttpsRequest(req) ? "https" : "http";
      const base = `${scheme}://${req.headers.host || ("localhost:" + PORT)}`;
      const staticUrls = [
        "/index.html", "/shop.html", "/about.html", "/support.html",
        "/track.html", "/privacy-policy.html", "/refund-policy.html", "/terms-and-conditions.html"
      ];
      const prodUrls = readProducts().map(p => `/product.html?id=${encodeURIComponent(p.id)}`);
      const all = staticUrls.concat(prodUrls);
      const xml = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
        ...all.map(u => `  <url><loc>${base}${u.replace(/&/g, "&amp;")}</loc></url>`),
        '</urlset>'
      ].join("\n");
      res.writeHead(200, Object.assign({
        "Content-Type": "application/xml; charset=utf-8",
        "Cache-Control": "public, max-age=300"
      }, SECURITY_HEADERS));
      return res.end(xml);
    }

    // =========================================================
    // 3. BLOCK SENSITIVE SERVER & DATABASE FILES FROM PUBLIC ACCESS
    // =========================================================
    const lowerPath = pathname.toLowerCase();
    if (
      lowerPath.startsWith("/data/") ||
      lowerPath === "/data" ||
      lowerPath.startsWith("/private/") ||
      lowerPath === "/private" ||
      lowerPath.startsWith("/.") ||
      lowerPath === "/server.js" ||
      lowerPath === "/package.json" ||
      lowerPath === "/package-lock.json" ||
      lowerPath.endsWith(".env")
    ) {
      res.writeHead(403, Object.assign({ "Content-Type": "text/plain; charset=utf-8" }, SECURITY_HEADERS));
      return res.end("403 Forbidden — Protected Resource");
    }

    // =========================================================
    // 4. PUBLIC STATIC FILES
    // =========================================================
    if (pathname === "/") pathname = "/index.html";
    if (!path.extname(pathname) && fs.existsSync(path.join(ROOT, pathname + ".html"))) {
      pathname = pathname + ".html";
    }

    const safePath = path.normalize(path.join(ROOT, pathname));
    if (!safePath.startsWith(ROOT)) {
      res.writeHead(403, Object.assign({ "Content-Type": "text/plain; charset=utf-8" }, SECURITY_HEADERS));
      return res.end("403 Forbidden");
    }

    fs.stat(safePath, (err, stat) => {
      if (err || !stat.isFile()) {
        const notFoundPage = path.join(ROOT, "404.html");
        if (fs.existsSync(notFoundPage)) {
          res.writeHead(404, Object.assign({ "Content-Type": "text/html; charset=utf-8" }, SECURITY_HEADERS));
          return fs.createReadStream(notFoundPage).pipe(res);
        }
        res.writeHead(404, Object.assign({ "Content-Type": "text/html; charset=utf-8" }, SECURITY_HEADERS));
        return res.end("<!doctype html><meta charset='utf-8'><title>404 — Rot n Dirt</title><body style='font-family:sans-serif;padding:48px;background:#ffffff;color:#000000'><h1>404 — Halaman Tidak Ditemukan</h1><p><a href='/index.html' style='color:#000000'>Kembali ke Beranda Rot n Dirt</a></p></body>");
      }
      const ext = path.extname(safePath).toLowerCase();
      res.writeHead(200, Object.assign({
        "Content-Type": MIME[ext] || "application/octet-stream",
        "Cache-Control": "no-cache"
      }, SECURITY_HEADERS));
      fs.createReadStream(safePath).pipe(res);
    });
  } catch (e) {
    sendJson(res, 500, { ok: false, error: e.message || "Internal Server Error" });
  }
});

server.listen(PORT, HOST, () => {
  ensureOrdersDb();
  ensureProductsDb();
  ensureSiteMediaDb();
  ensureAdminAuthRecord();
  ensureUsersDb();
  console.log(`Rot n Dirt Storefront & Protected Admin Panel running at http://${HOST}:${PORT} (local: http://localhost:${PORT})`);
});
