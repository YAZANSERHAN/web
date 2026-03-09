"use strict";

require("dotenv").config();

/* ── Init crypto engine FIRST (generates/loads keyring) ── */
const CE = require("./crypto-engine").init();

/* ── Wire crypto engine into DB layer ── */
const { Users, Trades, Notifications, Audit, Sessions, Meta, setCryptoEngine } = require("./db");
setCryptoEngine(CE);

const express        = require("express");
const helmet         = require("helmet");
const cors           = require("cors");
const cookieParser   = require("cookie-parser");
const session        = require("express-session");
const rateLimit      = require("express-rate-limit");
const bcrypt         = require("bcryptjs");
const jwt            = require("jsonwebtoken");
const morgan         = require("morgan");
const path           = require("path");
const crypto         = require("crypto");
const fs             = require("fs");
const http           = require("http");
const WebSocket      = require("ws");
const nodemailer     = require("nodemailer");
const speakeasy      = require("speakeasy");
const QRCode         = require("qrcode");
const passport       = require("passport");
const GoogleStrategy = require("passport-google-oauth20").Strategy;
const { v4: uuid }   = require("uuid");

const app    = express();
const server = http.createServer(app);
const wss    = new WebSocket.Server({ server, path: "/ws" });
const PORT   = process.env.PORT   || 3000;
const PROD   = process.env.NODE_ENV === "production";
const APP_URL= process.env.APP_URL || `http://localhost:${PORT}`;

/* ─── Ephemeral in-memory ─── */
const captchaStore  = new Map(); // token → { answer, expires }
const jtiBlacklist  = new Set(); // revoked JWT JTIs
const loginAttempts = new Map(); // key → { count, lockedUntil }
const pending2FA    = new Map(); // tempToken → { userId, expires }
const wsClients     = new Map(); // userId → Set<ws>

/* Prune expired sessions every 6h */
setInterval(() => { Sessions.pruneExpired(); }, 6 * 3600_000);

/* ═══════════════════════════════════════════════════════════
   FIRST BOOT — admin from env, random password, printed once
   ═══════════════════════════════════════════════════════════ */
async function bootstrap() {
  if (Meta.isBootstrapped()) return;

  const adminEmail = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
  const adminName  = (process.env.ADMIN_NAME  || "System Administrator").trim();

  if (!adminEmail) {
    console.warn("\n⚠  ADMIN_EMAIL not set in .env — skipping bootstrap.");
    console.warn("   Set ADMIN_EMAIL then restart.\n");
    return;
  }

  /* Random secure password — shown once, never stored in plaintext */
  const rawPw = [
    CE._random(3),
    CE._random(3).toUpperCase(),
    `${Math.floor(Math.random() * 9000) + 1000}`,
    "!$",
  ].join("-");

  const passwordHash = await bcrypt.hash(rawPw, 13);

  const user = Users.create({
    email:        adminEmail,
    name:         adminName,
    role:         "admin",
    passwordHash,
    verified:     true,
    active:       true,
    department:   "Executive",
  });

  Notifications.create(user.id, "security", "Admin account created. Enable 2FA immediately.");
  Audit.log("ADMIN_BOOTSTRAP", { email: adminEmail }, user.id);
  Meta.markBootstrapped();

  console.log("\n╔════════════════════════════════════════════════════╗");
  console.log("║         AXIOM — INITIAL ADMIN CREDENTIALS          ║");
  console.log("╠════════════════════════════════════════════════════╣");
  console.log(`║  Email    : ${adminEmail.padEnd(38)}║`);
  console.log(`║  Password : ${rawPw.padEnd(38)}║`);
  console.log("╠════════════════════════════════════════════════════╣");
  console.log("║  ⚠  COPY THIS NOW. It will NOT appear again.       ║");
  console.log("║  ⚠  Enable 2FA from your profile after login.      ║");
  console.log("╚════════════════════════════════════════════════════╝\n");
}

/* ═══════════════════════════════════════════════════════════
   UTILITIES
   ═══════════════════════════════════════════════════════════ */
const rand = (a, b) => Math.floor(Math.random() * (b - a + 1)) + a;

function sanitize(v) {
  if (typeof v !== "string") return "";
  return v.replace(/[<>&"'`]/g, c =>
    ({"<":"&lt;",">":"&gt;","&":"&amp;",'"':"&quot;","'":"&#x27;","`":"&#x60;"})[c]
  ).trim().slice(0, 1024);
}

const validEmail    = e => typeof e === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e) && e.length < 254;
const validPassword = p => typeof p === "string" && p.length >= 8 &&
  /[A-Z]/.test(p) && /[a-z]/.test(p) && /\d/.test(p) && /[^A-Za-z0-9]/.test(p);

/* ── Captcha ── */
function newCaptcha() {
  const ops = ["+", "-", "×"];
  const op  = ops[rand(0, 2)];
  let a, b, answer;
  if      (op === "+") { a = rand(8, 49);  b = rand(5, 29);  answer = a + b; }
  else if (op === "-") { a = rand(20, 70); b = rand(1, a-1); answer = a - b; }
  else                 { a = rand(2, 12);  b = rand(2, 9);   answer = a * b; }
  return { expr: `${a} ${op} ${b} = ?`, answer };
}

function checkCaptcha(token, ans) {
  const e = captchaStore.get(token);
  if (!e || Date.now() > e.expires) { captchaStore.delete(token); return false; }
  const ok = parseInt(ans, 10) === e.answer;
  captchaStore.delete(token);
  return ok;
}

/* ── JWT RS256 (private key signs, public key verifies) ── */
function signAccess(user) {
  return jwt.sign(
    { sub: user.id, email: user.email, role: user.role, name: user.name, jti: uuid() },
    CE.jwtPrivateKey,
    { algorithm: "RS256", expiresIn: "8h", issuer: "axiom", keyid: CE.jwtKeyId }
  );
}

function signRefresh(userId) {
  return jwt.sign(
    { sub: userId, jti: uuid() },
    CE.jwtPrivateKey,
    { algorithm: "RS256", expiresIn: "30d", issuer: "axiom", keyid: CE.jwtKeyId }
  );
}

function verifyAccess(token) {
  try {
    const p = jwt.verify(token, CE.jwtPublicKey, { algorithms: ["RS256"], issuer: "axiom" });
    return jtiBlacklist.has(p.jti) ? null : p;
  } catch { return null; }
}

function verifyRefresh(token) {
  try { return jwt.verify(token, CE.jwtPublicKey, { algorithms: ["RS256"], issuer: "axiom" }); }
  catch { return null; }
}

/* ── Cookies ── */
function setAuthCookies(res, access, refresh) {
  const base = { httpOnly: true, secure: PROD, sameSite: "strict", signed: true };
  res.cookie("__ax_at", access,  { ...base, maxAge: 8 * 3600_000 });
  res.cookie("__ax_rt", refresh, { ...base, maxAge: 30 * 24 * 3600_000, path: "/api/auth" });
}
function clearAuthCookies(res) {
  res.clearCookie("__ax_at", { sameSite: "strict" });
  res.clearCookie("__ax_rt", { sameSite: "strict", path: "/api/auth" });
}

/* ── Email tokens (HMAC-signed, not stored in DB) ── */
function makeEmailToken(userId, type, ttlMs = 24 * 3600_000) {
  return CE.signToken({ userId, type }, ttlMs);
}
function consumeEmailToken(token, expectedType) {
  const data = CE.verifyToken(token);
  if (!data || data.type !== expectedType) return null;
  return data.userId;
}

/* ── Brute-force protection ── */
const lockKey = (ip, em) => `${CE.hashIP(ip)}|${CE.hashForStorage(em)}`;

function checkLockout(ip, email) {
  const r = loginAttempts.get(lockKey(ip, email));
  if (!r) return null;
  if (Date.now() < r.lockedUntil) return Math.ceil((r.lockedUntil - Date.now()) / 1000);
  loginAttempts.delete(lockKey(ip, email));
  return null;
}

function failLogin(ip, email) {
  const key = lockKey(ip, email);
  const r   = loginAttempts.get(key) || { count: 0, lockedUntil: 0 };
  r.count++;
  if (r.count >= 5) r.lockedUntil = Date.now() + 15 * 60_000;
  loginAttempts.set(key, r);
  return r;
}

function clearAttempts(ip, email) { loginAttempts.delete(lockKey(ip, email)); }

/* ── Notifications + WebSocket ── */
function pushNotif(userId, type, msg) {
  const n = Notifications.create(userId, type, msg);
  broadcast(userId, { event: "notification", data: n });
}

function broadcast(userId, payload) {
  (wsClients.get(userId) || new Set()).forEach(ws => {
    if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(payload));
  });
}

function broadcastAll(payload) {
  const msg = JSON.stringify(payload);
  wss.clients.forEach(ws => { if (ws.readyState === WebSocket.OPEN) ws.send(msg); });
}

/* ═══════════════════════════════════════════════════════════
   EMAIL SERVICE
   ═══════════════════════════════════════════════════════════ */
const mailer = nodemailer.createTransport({
  host:   process.env.SMTP_HOST || "smtp.gmail.com",
  port:   parseInt(process.env.SMTP_PORT || "587"),
  secure: parseInt(process.env.SMTP_PORT || "587") === 465,
  auth:   { user: process.env.SMTP_USER || "", pass: process.env.SMTP_PASS || "" },
});

async function sendMail({ to, subject, html }) {
  if (!process.env.SMTP_USER) {
    console.log(`\n[DEV EMAIL → ${to}]\nSubject: ${subject}\n`);
    return;
  }
  await mailer.sendMail({ from: process.env.SMTP_FROM || "Axiom <noreply@axiom.com>", to, subject, html });
}

function emailTemplate(heading, body) {
  return `<!DOCTYPE html><html><head><meta charset="UTF-8"><style>
  body{margin:0;background:#0a0a10;font-family:'Segoe UI',sans-serif}
  .w{max-width:500px;margin:40px auto;background:#12121e;border-radius:16px;border:1px solid rgba(255,255,255,0.08);overflow:hidden}
  .h{padding:32px;background:linear-gradient(135deg,#111,#1a1a2e);text-align:center}
  .logo{font-size:24px;font-weight:900;letter-spacing:.3em;color:#c89a2a}
  .b{padding:36px;color:#b0b0c8;font-size:15px;line-height:1.7}
  h2{color:#f0f0f8;margin:0 0 18px;font-size:20px}
  .btn{display:inline-block;margin:20px 0;padding:13px 28px;background:linear-gradient(135deg,#c89a2a,#e8b84b);color:#000;font-weight:700;border-radius:10px;text-decoration:none;font-size:14px}
  .code{background:#1c1c2e;border:1px solid rgba(255,255,255,0.1);border-radius:8px;padding:18px;text-align:center;font-size:26px;font-family:monospace;letter-spacing:.3em;color:#e8b84b;margin:20px 0}
  .f{padding:20px;text-align:center;font-size:11px;color:#404060;border-top:1px solid rgba(255,255,255,0.05)}
  </style></head><body>
  <div class="w"><div class="h"><div class="logo">AXIOM</div></div>
  <div class="b"><h2>${heading}</h2>${body}</div>
  <div class="f">© ${new Date().getFullYear()} Axiom Management · This is an automated security email.</div>
  </div></body></html>`;
}

/* ═══════════════════════════════════════════════════════════
   EXPRESS MIDDLEWARE STACK
   ═══════════════════════════════════════════════════════════ */
app.set("trust proxy", 1);

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc:  ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com", "https://cdnjs.cloudflare.com", "https://accounts.google.com"],
      styleSrc:   ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com", "https://fonts.gstatic.com"],
      fontSrc:    ["'self'", "https://fonts.gstatic.com", "data:"],
      imgSrc:     ["'self'", "data:", "blob:", "https://lh3.googleusercontent.com"],
      connectSrc: ["'self'", "ws:", "wss:"],
      frameSrc:   ["'none'"],
      objectSrc:  ["'none'"],
      workerSrc:  ["'self'", "blob:"],
      baseUri:    ["'self'"],
      formAction: ["'self'"],
    },
  },
  hsts:                   { maxAge: 63072000, includeSubDomains: true, preload: true },
  crossOriginEmbedderPolicy: false,
}));

app.use((_, res, next) => {
  res.removeHeader("X-Powered-By");
  res.setHeader("X-Frame-Options",          "DENY");
  res.setHeader("X-Content-Type-Options",   "nosniff");
  res.setHeader("Referrer-Policy",          "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy",       "geolocation=(), camera=(), microphone=(), payment=()");
  next();
});

app.use(cors({ origin: true, credentials: true }));
app.use(morgan(":method :url :status :response-time ms - :remote-addr"));
app.use(express.json({ limit: "32kb" }));
app.use(express.urlencoded({ extended: false, limit: "32kb" }));
app.use(cookieParser(CE.cookieSecret));
app.use(session({
  secret: CE.sessionSecret, name: "__ax_s",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, secure: PROD, sameSite: "lax", maxAge: 86400_000 },
}));
app.use((req, _, next) => { req.id = uuid(); next(); });

/* Rate limiters */
const limiter  = (w, m, opts={}) => rateLimit({ windowMs: w, max: m, standardHeaders: true, legacyHeaders: false, ...opts });
const gLimit   = limiter(15*60_000, 600);
const aLimit   = limiter(15*60_000, 12, { skipSuccessfulRequests: true, message: { error: "Too many attempts. Try again in 15 minutes." } });
const apiLimit = limiter(60_000, 200);
const capLimit = limiter(60_000, 40);

app.use(gLimit);
app.use("/api/", apiLimit);
app.use(express.static(path.join(__dirname, "public"), {
  maxAge: PROD ? "7d" : 0,
  setHeaders(res) { res.setHeader("X-Content-Type-Options", "nosniff"); }
}));

/* Passport */
app.use(passport.initialize());
app.use(passport.session());
passport.serializeUser((u, done) => done(null, u.id));
passport.deserializeUser((id, done) => done(null, Users.findById(id)));

if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
  passport.use(new GoogleStrategy({
    clientID:     process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL:  `${APP_URL}/api/auth/google/callback`,
  }, async (_, __, profile, done) => {
    try {
      let user = Users.findByGoogleId(profile.id);
      if (!user) {
        const email = profile.emails?.[0]?.value || "";
        user = Users.findByEmail(email);
        if (user) {
          user = Users.update(user.id, { googleId: profile.id, verified: true });
        } else {
          user = Users.create({
            email,
            name:       profile.displayName || "Google User",
            role:       "user",
            googleId:   profile.id,
            verified:   true,
            department: "Trading",
          });
          Notifications.create(user.id, "info", "Welcome to Axiom! Your account is active.");
          Audit.log("OAUTH_REGISTER", { provider: "google" }, user.id);
        }
      }
      done(null, user);
    } catch (e) { done(e); }
  }));
}

/* ── Auth middleware ── */
function requireAuth(req, res, next) {
  const token = req.signedCookies["__ax_at"] ||
    (req.headers.authorization || "").replace(/^Bearer\s+/, "");
  const p = verifyAccess(token);
  if (!p) return res.status(401).json({ error: "Unauthorized." });
  const user = Users.findById(p.sub);
  if (!user || !user.active) return res.status(401).json({ error: "Account inactive." });
  req.user    = user;
  req.payload = p;
  next();
}

function requireRole(...roles) {
  return (req, res, next) =>
    roles.includes(req.user?.role) ? next() : res.status(403).json({ error: "Access denied." });
}

/* ═══════════════════════════════════════════════════════════
   ── API ROUTES ──
   ═══════════════════════════════════════════════════════════ */

/* ── Captcha ── */
app.get("/api/captcha", capLimit, (_, res) => {
  const { expr, answer } = newCaptcha();
  const token = CE._random(24);
  captchaStore.set(token, { answer, expires: Date.now() + 300_000 });
  setTimeout(() => captchaStore.delete(token), 300_000);
  res.json({ token, expression: expr });
});

/* ── Register ── */
app.post("/api/auth/register", aLimit, async (req, res) => {
  try {
    const { name, email, password, captchaToken, captchaAnswer, acceptTerms } = req.body;

    if (!acceptTerms)
      return res.status(400).json({ error: "You must accept the Terms of Service." });
    if (!checkCaptcha(captchaToken, captchaAnswer))
      return res.status(400).json({ error: "Captcha failed. Please refresh and try again." });

    const cleanEmail = sanitize(email).toLowerCase();
    const cleanName  = sanitize(name);

    if (!validEmail(cleanEmail))  return res.status(400).json({ error: "Invalid email address." });
    if (!validPassword(password)) return res.status(400).json({ error: "Password must be 8+ chars with uppercase, lowercase, number, and symbol." });
    if (cleanName.length < 2)     return res.status(400).json({ error: "Name too short." });
    if (Users.findByEmail(cleanEmail)) return res.status(409).json({ error: "An account with that email already exists." });

    const passwordHash = await bcrypt.hash(password, 13);
    const user = Users.create({ email: cleanEmail, name: cleanName, passwordHash, department: "Trading" });

    Notifications.create(user.id, "info", "Welcome! Please verify your email to activate your account.");

    const token     = makeEmailToken(user.id, "verify-email");
    const verifyUrl = `${APP_URL}/api/auth/verify-email?token=${token}`;

    await sendMail({
      to:      cleanEmail,
      subject: "Axiom — Verify Your Email",
      html:    emailTemplate("Verify Your Email Address",
        `<p>Hello ${cleanName},</p>
         <p>Thank you for registering. Please verify your email address to activate your account.</p>
         <p style="text-align:center"><a class="btn" href="${verifyUrl}">Verify Email</a></p>
         <p>This link expires in 24 hours. If you did not register, ignore this email.</p>`
      ),
    });

    Audit.log("REGISTER", { email: cleanEmail }, user.id, req.ip, req.headers["user-agent"]);
    res.status(201).json({ message: "Account created. Check your email to verify your account." });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Registration failed. Please try again." });
  }
});

/* ── Verify Email ── */
app.get("/api/auth/verify-email", async (req, res) => {
  const userId = consumeEmailToken(req.query.token, "verify-email");
  if (!userId) return res.redirect("/?error=invalid-token");

  const user = Users.findById(userId);
  if (!user) return res.redirect("/?error=not-found");

  Users.update(userId, { verified: true });
  Notifications.create(userId, "success", "Email verified. Your account is now fully active.");
  Audit.log("EMAIL_VERIFIED", {}, userId, req.ip);

  res.redirect("/?verified=1");
});

/* ── Login ── */
app.post("/api/auth/login", aLimit, async (req, res) => {
  try {
    const { email, password, captchaToken, captchaAnswer, rememberMe } = req.body;
    const cleanEmail = sanitize(email).toLowerCase();

    /* Check lockout */
    const remaining = checkLockout(req.ip, cleanEmail);
    if (remaining) return res.status(429).json({ error: `Account locked. Try again in ${remaining}s.` });

    /* Validate captcha */
    if (!checkCaptcha(captchaToken, captchaAnswer))
      return res.status(400).json({ error: "Captcha failed. Please refresh and try again." });

    const user = Users.findByEmail(cleanEmail);

    /* Constant-time check even if user not found */
    const hash         = user?.passwordHash || "$2b$13$invalidhashinvalidhashinvalidhashinvalidhash0000000000000";
    const passwordMatch = await bcrypt.compare(password || "", hash);

    if (!user || !passwordMatch) {
      failLogin(req.ip, cleanEmail);
      Audit.log("LOGIN_FAIL", { email: cleanEmail }, null, req.ip, req.headers["user-agent"]);
      return res.status(401).json({ error: "Invalid credentials." });
    }

    if (!user.active)   return res.status(403).json({ error: "Account suspended. Contact support." });
    if (!user.verified) return res.status(403).json({ error: "Please verify your email before signing in.", code: "UNVERIFIED" });

    clearAttempts(req.ip, cleanEmail);

    /* 2FA check */
    if (user.twoFAEnabled) {
      const tempToken = CE._random(32);
      pending2FA.set(tempToken, { userId: user.id, expires: Date.now() + 10 * 60_000 });
      setTimeout(() => pending2FA.delete(tempToken), 10 * 60_000);
      return res.json({ requires2FA: true, tempToken });
    }

    /* Issue tokens */
    const access  = signAccess(user);
    const refresh = signRefresh(user.id);
    Sessions.create(user.id, refresh);
    setAuthCookies(res, access, refresh);
    Users.update(user.id, { lastLoginAt: Date.now() });

    Audit.log("LOGIN", { method: "password" }, user.id, req.ip, req.headers["user-agent"]);
    pushNotif(user.id, "info", `New login from ${req.ip}. If this wasn't you, secure your account.`);

    res.json({ user: Users.safeView(Users.findById(user.id)) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Login failed." });
  }
});

/* ── 2FA Verify (TOTP) ── */
app.post("/api/auth/2fa/verify", aLimit, (req, res) => {
  const { tempToken, code } = req.body;
  const record = pending2FA.get(tempToken);

  if (!record || Date.now() > record.expires) {
    pending2FA.delete(tempToken);
    return res.status(401).json({ error: "Session expired. Please log in again." });
  }

  const user = Users.findById(record.userId);
  if (!user || !user.twoFASecret)
    return res.status(401).json({ error: "2FA not configured." });

  const valid = speakeasy.totp.verify({
    secret:   user.twoFASecret,
    encoding: "base32",
    token:    String(code).replace(/\s/g, ""),
    window:   1,
  });

  if (!valid) {
    Audit.log("2FA_FAIL", {}, user.id, req.ip);
    return res.status(401).json({ error: "Invalid authenticator code." });
  }

  pending2FA.delete(tempToken);

  const access  = signAccess(user);
  const refresh = signRefresh(user.id);
  Sessions.create(user.id, refresh);
  setAuthCookies(res, access, refresh);
  Users.update(user.id, { lastLoginAt: Date.now() });

  Audit.log("LOGIN", { method: "2fa-totp" }, user.id, req.ip, req.headers["user-agent"]);
  res.json({ user: Users.safeView(user) });
});

/* ── 2FA Setup — Generate secret & QR ── */
app.post("/api/auth/2fa/setup", requireAuth, async (req, res) => {
  const { base32, otpauth_url } = speakeasy.generateSecret({
    name:   `Axiom (${req.user.email})`,
    length: 32,
  });

  /* Store encrypted temporarily until confirmed */
  Users.update(req.user.id, { twoFASecret: base32 });

  const qr = await QRCode.toDataURL(otpauth_url);
  res.json({ qrCode: qr, manualKey: base32 });
});

/* ── 2FA Enable — Confirm code before activating ── */
app.post("/api/auth/2fa/enable", requireAuth, (req, res) => {
  const { code } = req.body;
  const user = Users.findById(req.user.id);

  if (!user.twoFASecret) return res.status(400).json({ error: "Run /2fa/setup first." });

  const valid = speakeasy.totp.verify({
    secret: user.twoFASecret, encoding: "base32",
    token: String(code).replace(/\s/g, ""), window: 1,
  });

  if (!valid) return res.status(400).json({ error: "Invalid code. Try again." });

  Users.update(req.user.id, { twoFAEnabled: true });
  Audit.log("2FA_ENABLED", {}, req.user.id, req.ip);
  pushNotif(req.user.id, "security", "Two-factor authentication has been enabled on your account.");
  res.json({ message: "2FA enabled." });
});

/* ── 2FA Disable ── */
app.post("/api/auth/2fa/disable", requireAuth, async (req, res) => {
  const { password } = req.body;
  const user = Users.findById(req.user.id);

  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) return res.status(401).json({ error: "Incorrect password." });

  Users.update(req.user.id, { twoFAEnabled: false, twoFASecret: null });
  Audit.log("2FA_DISABLED", {}, req.user.id, req.ip);
  pushNotif(req.user.id, "security", "Two-factor authentication has been disabled.");
  res.json({ message: "2FA disabled." });
});

/* ── Google OAuth ── */
app.get("/api/auth/google",
  passport.authenticate("google", { scope: ["profile", "email"] })
);
app.get("/api/auth/google/callback",
  passport.authenticate("google", { failureRedirect: "/?error=oauth-failed", session: false }),
  (req, res) => {
    const access  = signAccess(req.user);
    const refresh = signRefresh(req.user.id);
    Sessions.create(req.user.id, refresh);
    setAuthCookies(res, access, refresh);
    Users.update(req.user.id, { lastLoginAt: Date.now() });
    Audit.log("LOGIN", { method: "google-oauth" }, req.user.id, req.ip);
    res.redirect("/");
  }
);

/* ── Refresh Token ── */
app.post("/api/auth/refresh", (req, res) => {
  const rawToken = req.signedCookies["__ax_rt"];
  if (!rawToken) return res.status(401).json({ error: "No refresh token." });

  const payload = verifyRefresh(rawToken);
  if (!payload) return res.status(401).json({ error: "Invalid or expired refresh token." });

  const session = Sessions.find(rawToken);
  if (!session) return res.status(401).json({ error: "Session revoked." });

  const user = Users.findById(payload.sub);
  if (!user || !user.active) return res.status(401).json({ error: "Account inactive." });

  /* Rotate refresh token */
  Sessions.revoke(rawToken);
  const newAccess  = signAccess(user);
  const newRefresh = signRefresh(user.id);
  Sessions.create(user.id, newRefresh);
  setAuthCookies(res, newAccess, newRefresh);

  res.json({ ok: true });
});

/* ── Logout ── */
app.post("/api/auth/logout", requireAuth, (req, res) => {
  /* Blacklist current JTI */
  if (req.payload?.jti) jtiBlacklist.add(req.payload.jti);

  const rawRefresh = req.signedCookies["__ax_rt"];
  if (rawRefresh) Sessions.revoke(rawRefresh);

  clearAuthCookies(res);
  Audit.log("LOGOUT", {}, req.user.id, req.ip);
  res.json({ message: "Signed out." });
});

/* ── Logout All Devices ── */
app.post("/api/auth/logout-all", requireAuth, (req, res) => {
  Sessions.revokeAll(req.user.id);
  clearAuthCookies(res);
  Audit.log("LOGOUT_ALL", {}, req.user.id, req.ip);
  res.json({ message: "All sessions revoked." });
});

/* ── Forgot Password ── */
app.post("/api/auth/forgot-password", aLimit, async (req, res) => {
  const email = sanitize(req.body.email || "").toLowerCase();

  /* Always respond the same — prevent email enumeration */
  const respond = () => res.json({ message: "If an account exists, a reset link has been sent." });

  if (!validEmail(email)) return respond();

  const user = Users.findByEmail(email);
  if (!user) return respond();

  const token    = makeEmailToken(user.id, "reset-password", 60 * 60_000); // 1h
  const resetUrl = `${APP_URL}/?reset=${token}`;

  await sendMail({
    to: email, subject: "Axiom — Reset Your Password",
    html: emailTemplate("Password Reset Request",
      `<p>You requested a password reset. Click below to set a new password.</p>
       <p style="text-align:center"><a class="btn" href="${resetUrl}">Reset Password</a></p>
       <p>This link expires in 1 hour. If you did not request this, no action is needed.</p>`
    ),
  });

  Audit.log("PASSWORD_RESET_REQUEST", {}, user.id, req.ip);
  respond();
});

/* ── Reset Password ── */
app.post("/api/auth/reset-password", aLimit, async (req, res) => {
  const { token, password } = req.body;

  const userId = consumeEmailToken(token, "reset-password");
  if (!userId) return res.status(400).json({ error: "Invalid or expired reset link." });
  if (!validPassword(password)) return res.status(400).json({ error: "Password must be 8+ chars with uppercase, lowercase, number, and symbol." });

  const hash = await bcrypt.hash(password, 13);
  Users.update(userId, { passwordHash: hash });
  Sessions.revokeAll(userId);
  pushNotif(userId, "security", "Your password has been changed. All sessions have been revoked.");
  Audit.log("PASSWORD_RESET", {}, userId, req.ip);

  res.json({ message: "Password updated. Please log in." });
});

/* ─────────────────────────────────────────────────────────
   PROTECTED API
   ───────────────────────────────────────────────────────── */

/* ── Me ── */
app.get("/api/me", requireAuth, (req, res) => {
  res.json(Users.safeView(req.user));
});

/* ── Update Profile ── */
app.patch("/api/me", requireAuth, async (req, res) => {
  const { name, department } = req.body;
  const patch = {};
  if (name       && sanitize(name).length >= 2) patch.name       = sanitize(name);
  if (department && sanitize(department).length) patch.department = sanitize(department);

  const updated = Users.update(req.user.id, patch);
  Audit.log("PROFILE_UPDATE", {}, req.user.id, req.ip);
  res.json(Users.safeView(updated));
});

/* ── Change Password ── */
app.post("/api/me/change-password", requireAuth, async (req, res) => {
  const { currentPassword, newPassword } = req.body;
  const user = Users.findById(req.user.id);

  const ok = await bcrypt.compare(currentPassword, user.passwordHash);
  if (!ok) return res.status(401).json({ error: "Current password is incorrect." });
  if (!validPassword(newPassword)) return res.status(400).json({ error: "New password is too weak." });

  const hash = await bcrypt.hash(newPassword, 13);
  Users.update(req.user.id, { passwordHash: hash });
  Sessions.revokeAll(req.user.id);
  clearAuthCookies(res);
  Audit.log("PASSWORD_CHANGE", {}, req.user.id, req.ip);
  pushNotif(req.user.id, "security", "Password changed. All other sessions have been revoked.");
  res.json({ message: "Password updated. Please log in again." });
});

/* ── Notifications ── */
app.get("/api/notifications",                requireAuth, (req, res) => {
  res.json(Notifications.forUser(req.user.id));
});
app.patch("/api/notifications/:id/read",     requireAuth, (req, res) => {
  Notifications.markRead(req.params.id, req.user.id);
  res.json({ ok: true });
});
app.post("/api/notifications/read-all",      requireAuth, (req, res) => {
  Notifications.markAllRead(req.user.id);
  res.json({ ok: true });
});

/* ── Trades ── */
app.get("/api/trades", requireAuth, (req, res) => {
  const limit  = Math.min(parseInt(req.query.limit  || "50"), 200);
  const offset = Math.max(parseInt(req.query.offset || "0"), 0);
  const trades = Trades.forUser(req.user.id, limit, offset);
  res.json({ trades, total: Trades.countForUser(req.user.id) });
});

app.post("/api/trades", requireAuth, (req, res) => {
  const { asset, side, entry, qty, notes } = req.body;

  if (!asset || !side || !entry || !qty)
    return res.status(400).json({ error: "Missing required fields." });
  if (!["BUY", "SELL"].includes(side))
    return res.status(400).json({ error: "Side must be BUY or SELL." });

  const trade = Trades.create({
    userId: req.user.id,
    asset:  sanitize(asset),
    side,
    entry:  parseFloat(entry),
    qty:    parseFloat(qty),
    notes:  sanitize(notes || ""),
    status: "OPEN",
  });

  Audit.log("TRADE_OPEN", { asset: trade.asset, side, qty }, req.user.id, req.ip);
  broadcast(req.user.id, { event: "trade_opened", data: trade });
  res.status(201).json(trade);
});

app.patch("/api/trades/:id", requireAuth, (req, res) => {
  const trade = Trades.findById(req.params.id);
  if (!trade || trade.userId !== req.user.id)
    return res.status(404).json({ error: "Trade not found." });

  const { exit, notes, status } = req.body;
  const patch = {};
  if (exit   != null) { patch.exit = parseFloat(exit); }
  if (notes  != null) { patch.notes = sanitize(notes); }
  if (status != null && ["OPEN", "CLOSED"].includes(status)) {
    patch.status   = status;
    patch.closedAt = status === "CLOSED" ? Date.now() : null;
    if (patch.exit || trade.exit) {
      const e   = patch.exit || trade.exit;
      patch.pnl = +((e - trade.entry) * trade.qty * (trade.side === "BUY" ? 1 : -1)).toFixed(2);
      patch.pctChange = +(((e - trade.entry) / trade.entry) * 100).toFixed(2);
    }
  }

  const updated = Trades.update(req.params.id, patch);
  if (status === "CLOSED") Audit.log("TRADE_CLOSE", { asset: trade.asset }, req.user.id, req.ip);
  res.json(updated);
});

app.delete("/api/trades/:id", requireAuth, (req, res) => {
  const trade = Trades.findById(req.params.id);
  if (!trade || trade.userId !== req.user.id)
    return res.status(404).json({ error: "Trade not found." });
  Trades.delete(req.params.id);
  res.json({ ok: true });
});

/* ── Activity Log (own) ── */
app.get("/api/activity", requireAuth, (req, res) => {
  res.json(Audit.forUser(req.user.id));
});

/* ─────────────────────────────────────────────────────────
   ADMIN ROUTES
   ───────────────────────────────────────────────────────── */
app.get("/api/admin/users", requireAuth, requireRole("admin", "manager"), (req, res) => {
  const users = Users.all().map(u => Users.safeView(u));
  res.json(users);
});

app.get("/api/admin/users/:id", requireAuth, requireRole("admin"), (req, res) => {
  const user = Users.findById(req.params.id);
  if (!user) return res.status(404).json({ error: "Not found." });
  res.json(Users.safeView(user));
});

app.patch("/api/admin/users/:id", requireAuth, requireRole("admin"), (req, res) => {
  const { active, role, department } = req.body;
  const patch = {};
  if (active    != null) patch.active     = Boolean(active);
  if (role      != null && ["admin","manager","user"].includes(role)) patch.role = role;
  if (department!= null) patch.department = sanitize(department);

  const updated = Users.update(req.params.id, patch);
  if (!updated) return res.status(404).json({ error: "Not found." });
  Audit.log("ADMIN_USER_UPDATE", { targetId: req.params.id, patch }, req.user.id, req.ip);
  res.json(Users.safeView(updated));
});

app.delete("/api/admin/users/:id", requireAuth, requireRole("admin"), (req, res) => {
  if (req.params.id === req.user.id)
    return res.status(400).json({ error: "Cannot delete your own account." });
  Users.delete(req.params.id);
  Trades.deleteForUser(req.params.id);
  Notifications.deleteForUser(req.params.id);
  Sessions.revokeAll(req.params.id);
  Audit.log("ADMIN_USER_DELETE", { targetId: req.params.id }, req.user.id, req.ip);
  res.json({ ok: true });
});

app.get("/api/admin/audit", requireAuth, requireRole("admin"), (req, res) => {
  const limit = Math.min(parseInt(req.query.limit || "200"), 1000);
  res.json(Audit.recent(limit));
});

app.get("/api/admin/stats", requireAuth, requireRole("admin", "manager"), (req, res) => {
  const users  = Users.all();
  const trades = Trades.all(1000);
  res.json({
    totalUsers:   Users.count(),
    activeUsers:  users.filter(u => u.active).length,
    verifiedUsers:users.filter(u => u.verified).length,
    totalTrades:  Trades.count(),
    openTrades:   trades.filter(t => t.status === "OPEN").length,
    closedTrades: trades.filter(t => t.status === "CLOSED").length,
  });
});

/* ── Public key endpoint (for external JWT verification) ── */
app.get("/api/.well-known/jwks.json", (req, res) => {
  res.json({ keys: [{ kty: "RSA", use: "sig", alg: "RS256", kid: CE.jwtKeyId }] });
});

/* ── Health ── */
app.get("/api/health", (_, res) => res.json({ status: "ok", ts: Date.now() }));

/* ── SPA fallback ── */
app.get("*", (_, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

/* ═══════════════════════════════════════════════════════════
   WEBSOCKET
   ═══════════════════════════════════════════════════════════ */
wss.on("connection", (ws, req) => {
  const params = new URLSearchParams(req.url.replace("/ws?", ""));
  const token  = params.get("token");
  const payload = token ? verifyAccess(token) : null;

  if (!payload) { ws.close(1008, "Unauthorized"); return; }

  const userId = payload.sub;
  if (!wsClients.has(userId)) wsClients.set(userId, new Set());
  wsClients.get(userId).add(ws);

  ws.send(JSON.stringify({ event: "connected", data: { ts: Date.now() } }));

  ws.on("message", (raw) => {
    try {
      const msg = JSON.parse(raw);
      if (msg.type === "ping") ws.send(JSON.stringify({ event: "pong" }));
    } catch {}
  });

  ws.on("close",   () => { wsClients.get(userId)?.delete(ws); });
  ws.on("error",   (e) => { console.error("WS error:", e.message); });
});

/* ═══════════════════════════════════════════════════════════
   START
   ═══════════════════════════════════════════════════════════ */
bootstrap().then(() => {
  server.listen(PORT, () => {
    console.log(`\n✔  Axiom Platform → http://localhost:${PORT}`);
    console.log(`   Environment : ${process.env.NODE_ENV || "development"}`);
    console.log(`   JWT signing : RS256 (RSA-2048)`);
    console.log(`   DB crypto   : AES-256-GCM envelope encryption`);
    console.log(`   Keyring     : data/.keyring.json\n`);
  });
});