"use strict";

/**
 * db.js — Axiom Database Layer
 *
 * All PII and sensitive fields are AES-256-GCM encrypted at rest.
 * The DB file contains NO plaintext passwords, emails, or secrets.
 *
 * Encrypted fields:
 *   users:  email, name, twoFASecret, googleId
 *   trades: notes
 *   audit:  meta (full object)
 *   notifs: message
 */

const path     = require("path");
const fs       = require("fs");
const low      = require("lowdb");
const FileSync = require("lowdb/adapters/FileSync");
const crypto   = require("crypto");
const { v4: uuid } = require("uuid");

/* crypto-engine is initialized before db.js is used */
let CE = null;
function setCryptoEngine(engine) { CE = engine; }

const DB_PATH = process.env.DB_PATH
  ? path.resolve(process.env.DB_PATH)
  : path.join(__dirname, "data", "axiom.db.json");

const dir = path.dirname(DB_PATH);
if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

const adapter = new FileSync(DB_PATH);
const db      = low(adapter);

/* ── Schema defaults ── */
db.defaults({
  users:         [],
  trades:        [],
  notifications: [],
  auditLog:      [],
  sessions:      [],
  _meta:         { bootstrapped: false, schemaVersion: "2.0.0", createdAt: null },
}).write();

/* Lock file permissions */
try { fs.chmodSync(DB_PATH, 0o600); } catch {}

/* ══════════════════════════════════════════════════════════
   ENCRYPTION HELPERS
   ══════════════════════════════════════════════════════════ */

/** Encrypt a field before writing to DB */
const enc  = v => (v == null ? null : CE.encrypt(String(v)));

/** Decrypt a field after reading from DB */
const dec  = v => (v == null ? null : CE.decrypt(v));

/** Encrypt an object field */
const encObj = v => (v == null ? null : CE.encryptObject(v));

/** Decrypt an object field */
const decObj = v => (v == null ? null : CE.decryptObject(v));

/* ══════════════════════════════════════════════════════════
   USER MODEL
   Stored:  id (plain), email (enc), name (enc), role (plain),
            passwordHash (bcrypt — already one-way),
            verified, active (plain flags),
            googleId (enc), avatar (enc), department (enc),
            twoFAEnabled (plain), twoFASecret (enc),
            createdAt, lastLoginAt (plain timestamps),
            stats (enc object), emailIndex (HMAC of email for lookups)
   ══════════════════════════════════════════════════════════ */

/**
 * emailIndex: HMAC-SHA256(email) stored in plaintext for O(1) lookup
 * without revealing the actual email.
 */
function emailIndex(email) {
  return crypto
    .createHmac("sha256", Buffer.from(CE.hmacSecret, "hex"))
    .update(email.toLowerCase().trim())
    .digest("hex");
}

function googleIndex(googleId) {
  return crypto
    .createHmac("sha256", Buffer.from(CE.hmacSecret, "hex"))
    .update(googleId)
    .digest("hex");
}

const Users = {
  /** Internal: decrypt a raw DB record */
  _decrypt(raw) {
    if (!raw) return null;
    try {
      return {
        id:           raw.id,
        email:        dec(raw._email),
        name:         dec(raw._name),
        role:         raw.role,
        passwordHash: raw.passwordHash,
        verified:     raw.verified,
        active:       raw.active,
        googleId:     dec(raw._googleId),
        avatar:       dec(raw._avatar),
        department:   dec(raw._department),
        twoFAEnabled: raw.twoFAEnabled,
        twoFASecret:  dec(raw._twoFASecret),
        createdAt:    raw.createdAt,
        lastLoginAt:  raw.lastLoginAt,
        stats:        decObj(raw._stats) || { portfolioValue: 0, trades: 0, winRate: 0, pnl: 0, openPositions: 0 },
        /* index fields — not exposed */
        _emailIndex:  raw._emailIndex,
        _googleIndex: raw._googleIndex,
      };
    } catch (e) {
      console.error("User decrypt failed:", e.message);
      return null;
    }
  },

  /** Internal: build encrypted DB record */
  _encrypt(data) {
    const email    = (data.email || "").toLowerCase().trim();
    const name     = data.name || "";
    const avatar   = name.split(" ").map(w => w[0]).join("").slice(0, 2).toUpperCase();
    return {
      id:            data.id || uuid(),
      role:          data.role || "user",
      passwordHash:  data.passwordHash || null,
      verified:      data.verified  || false,
      active:        data.active    !== false,
      twoFAEnabled:  data.twoFAEnabled || false,
      createdAt:     data.createdAt || Date.now(),
      lastLoginAt:   data.lastLoginAt || null,
      /* Encrypted fields */
      _email:        enc(email),
      _name:         enc(name),
      _googleId:     enc(data.googleId || null),
      _avatar:       enc(data.avatar || avatar),
      _department:   enc(data.department || "Trading"),
      _twoFASecret:  enc(data.twoFASecret || null),
      _stats:        encObj(data.stats || { portfolioValue: 0, trades: 0, winRate: 0, pnl: 0, openPositions: 0 }),
      /* HMAC indexes for blind lookups */
      _emailIndex:   emailIndex(email),
      _googleIndex:  data.googleId ? googleIndex(data.googleId) : null,
    };
  },

  findById(id) {
    const raw = db.get("users").find({ id }).value();
    return this._decrypt(raw);
  },

  findByEmail(email) {
    const idx = emailIndex((email || "").toLowerCase().trim());
    const raw = db.get("users").find({ _emailIndex: idx }).value();
    return this._decrypt(raw);
  },

  findByGoogleId(googleId) {
    const idx = googleIndex(googleId);
    const raw = db.get("users").find({ _googleIndex: idx }).value();
    return this._decrypt(raw);
  },

  create(data) {
    const record = this._encrypt(data);
    db.get("users").push(record).write();
    return this._decrypt(record);
  },

  update(id, patch) {
    /* Re-encrypt only what changed */
    const raw    = db.get("users").find({ id }).value();
    if (!raw) return null;
    const merged = this._decrypt(raw);
    Object.assign(merged, patch);
    const updated = this._encrypt({ ...merged, id });
    db.get("users").find({ id }).assign(updated).write();
    return this._decrypt(updated);
  },

  updateStats(id, stats) {
    db.get("users").find({ id }).assign({ _stats: encObj(stats) }).write();
  },

  delete(id) {
    db.get("users").remove({ id }).write();
  },

  all() {
    return db.get("users").value().map(r => this._decrypt(r)).filter(Boolean);
  },

  count() {
    return db.get("users").size().value();
  },

  /** Return safe public view — no password hash, no 2FA secret */
  safeView(user) {
    if (!user) return null;
    const { passwordHash, twoFASecret, _emailIndex, _googleIndex, googleId, ...safe } = user;
    return safe;
  },
};

/* ══════════════════════════════════════════════════════════
   TRADE MODEL
   ══════════════════════════════════════════════════════════ */
const Trades = {
  _decrypt(raw) {
    if (!raw) return null;
    return {
      id:        raw.id,
      userId:    raw.userId,
      asset:     raw.asset,
      side:      raw.side,
      entry:     raw.entry,
      exit:      raw.exit,
      qty:       raw.qty,
      pnl:       raw.pnl,
      pctChange: raw.pctChange,
      status:    raw.status,
      openedAt:  raw.openedAt,
      closedAt:  raw.closedAt,
      notes:     dec(raw._notes),
    };
  },

  forUser(userId, limit = 100, offset = 0) {
    return db.get("trades")
      .filter({ userId })
      .orderBy(["openedAt"], ["desc"])
      .drop(offset)
      .take(limit)
      .value()
      .map(r => this._decrypt(r));
  },

  findById(id) {
    return this._decrypt(db.get("trades").find({ id }).value());
  },

  create(data) {
    const record = {
      id:        uuid(),
      userId:    data.userId,
      asset:     data.asset,
      side:      data.side,
      entry:     data.entry,
      exit:      data.exit || null,
      qty:       data.qty,
      pnl:       data.pnl || 0,
      pctChange: data.pctChange || 0,
      status:    data.status || "OPEN",
      openedAt:  Date.now(),
      closedAt:  data.closedAt || null,
      _notes:    enc(data.notes || ""),
    };
    db.get("trades").push(record).write();
    return this._decrypt(record);
  },

  update(id, patch) {
    const raw = db.get("trades").find({ id }).value();
    if (!raw) return null;
    const update = { ...patch };
    if (patch.notes !== undefined) {
      update._notes = enc(patch.notes);
      delete update.notes;
    }
    db.get("trades").find({ id }).assign(update).write();
    return this.findById(id);
  },

  delete(id) { db.get("trades").remove({ id }).write(); },
  deleteForUser(userId) { db.get("trades").remove({ userId }).write(); },
  count() { return db.get("trades").size().value(); },
  countForUser(userId) { return db.get("trades").filter({ userId }).size().value(); },

  all(limit = 500) {
    return db.get("trades")
      .orderBy(["openedAt"], ["desc"])
      .take(limit)
      .value()
      .map(r => this._decrypt(r));
  },
};

/* ══════════════════════════════════════════════════════════
   NOTIFICATIONS
   ══════════════════════════════════════════════════════════ */
const Notifications = {
  _decrypt(raw) {
    if (!raw) return null;
    return { id: raw.id, userId: raw.userId, type: raw.type, message: dec(raw._message), read: raw.read, createdAt: raw.createdAt };
  },

  forUser(userId, limit = 50) {
    return db.get("notifications")
      .filter({ userId })
      .orderBy(["createdAt"], ["desc"])
      .take(limit)
      .value()
      .map(r => this._decrypt(r));
  },

  create(userId, type, message) {
    const n = { id: uuid(), userId, type, _message: enc(message), read: false, createdAt: Date.now() };
    db.get("notifications").push(n).write();
    return this._decrypt(n);
  },

  markRead(id, userId) {
    db.get("notifications").find({ id, userId }).assign({ read: true }).write();
  },

  markAllRead(userId) {
    db.get("notifications")
      .filter({ userId, read: false })
      .each(n => { n.read = true; })
      .write();
  },

  unreadCount(userId) {
    return db.get("notifications").filter({ userId, read: false }).size().value();
  },

  deleteForUser(userId) { db.get("notifications").remove({ userId }).write(); },
};

/* ══════════════════════════════════════════════════════════
   AUDIT LOG
   meta is encrypted; userId & event type are searchable in plaintext
   ══════════════════════════════════════════════════════════ */
const Audit = {
  log(event, meta = {}, userId = null, ip = null, ua = null) {
    const entry = {
      id:        uuid(),
      event,                                /* event type searchable in plain */
      userId,
      _meta:     encObj(meta),              /* payload encrypted */
      _ip:       ip ? CE.hashIP(ip) : null, /* one-way hashed IP */
      _ua:       ua ? enc(ua.slice(0, 300)) : null,
      createdAt: Date.now(),
    };
    db.get("auditLog").unshift(entry).write();
    const size = db.get("auditLog").size().value();
    if (size > 10000) {
      db.set("auditLog", db.get("auditLog").take(10000).value()).write();
    }
    return entry;
  },

  recent(limit = 200) {
    return db.get("auditLog").take(limit).value().map(e => ({
      id:        e.id,
      event:     e.event,
      userId:    e.userId,
      meta:      decObj(e._meta),
      ip:        e._ip,
      ua:        dec(e._ua),
      createdAt: e.createdAt,
    }));
  },

  forUser(userId, limit = 50) {
    return db.get("auditLog").filter({ userId }).take(limit).value().map(e => ({
      id:        e.id,
      event:     e.event,
      meta:      decObj(e._meta),
      createdAt: e.createdAt,
    }));
  },
};

/* ══════════════════════════════════════════════════════════
   SESSIONS (refresh token storage)
   Only the SHA-256 hash of the refresh token is stored.
   ══════════════════════════════════════════════════════════ */
const Sessions = {
  create(userId, refreshToken) {
    const s = {
      id:          uuid(),
      userId,
      tokenHash:   CE.hashForStorage(refreshToken),  /* SHA-256, never plaintext */
      createdAt:   Date.now(),
      expiresAt:   Date.now() + 30 * 24 * 3600_000,
    };
    db.get("sessions").push(s).write();
    return s;
  },

  find(refreshToken) {
    const hash = CE.hashForStorage(refreshToken);
    const s    = db.get("sessions").find({ tokenHash: hash }).value();
    if (!s || s.expiresAt < Date.now()) {
      if (s) db.get("sessions").remove({ tokenHash: hash }).write();
      return null;
    }
    return s;
  },

  revoke(refreshToken) {
    db.get("sessions").remove({ tokenHash: CE.hashForStorage(refreshToken) }).write();
  },

  revokeAll(userId) {
    db.get("sessions").remove({ userId }).write();
  },

  pruneExpired() {
    db.get("sessions").remove(s => s.expiresAt < Date.now()).write();
  },
};

/* ══════════════════════════════════════════════════════════
   META
   ══════════════════════════════════════════════════════════ */
const Meta = {
  get()              { return db.get("_meta").value(); },
  set(patch)         { db.get("_meta").assign(patch).write(); },
  isBootstrapped()   { return db.get("_meta.bootstrapped").value() === true; },
  markBootstrapped() { db.get("_meta").assign({ bootstrapped: true, createdAt: Date.now() }).write(); },
};

module.exports = { db, Users, Trades, Notifications, Audit, 