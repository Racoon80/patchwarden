"""SQLite for what the web needs: users, sessions, audit. The engine keeps its JSON files (items, inventory, nights)."""
import json
import os
import sqlite3
import threading

import patchwarden as pw

_lock = threading.RLock()
_conn = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL COLLATE NOCASE,
  display TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL CHECK (role IN ('viewer','approver','admin')),
  auth TEXT NOT NULL DEFAULT 'local' CHECK (auth IN ('local','oidc')),
  pw_hash TEXT,
  totp_secret TEXT,
  totp_pending TEXT,
  oidc_sub TEXT UNIQUE,
  disabled INTEGER NOT NULL DEFAULT 0,
  created TEXT NOT NULL,
  last_login TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created TEXT NOT NULL,
  expires TEXT NOT NULL,
  ip TEXT,
  ua TEXT
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY,
  at TEXT NOT NULL,
  user TEXT,
  ip TEXT,
  action TEXT NOT NULL,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS audit_at ON audit(at);
CREATE TABLE IF NOT EXISTS item_log (
  id INTEGER PRIMARY KEY,
  item_id TEXT NOT NULL,
  at TEXT NOT NULL,
  what TEXT NOT NULL,
  by TEXT
);
CREATE INDEX IF NOT EXISTS item_log_item ON item_log(item_id);
CREATE TABLE IF NOT EXISTS app_codes (
  code_hash TEXT PRIMARY KEY,
  challenge TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS app_devices (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  created TEXT NOT NULL,
  last_used TEXT NOT NULL,
  apns TEXT,
  sandbox INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS alert_log (
  id INTEGER PRIMARY KEY,
  at TEXT NOT NULL,
  title TEXT NOT NULL,
  text TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_tokens (
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL COLLATE NOCASE,
  token_hash TEXT UNIQUE NOT NULL,
  created TEXT NOT NULL,
  last_used TEXT
);
"""


def conn():
    global _conn
    with _lock:
        if _conn is None:
            path = os.path.join(pw.DATA, "patchwarden.db")
            _conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
            _conn.row_factory = sqlite3.Row
            _conn.execute("PRAGMA journal_mode=WAL")
            _conn.execute("PRAGMA foreign_keys=ON")
            _conn.executescript(SCHEMA)
            os.chmod(path, 0o600)
        return _conn


def q(sql, args=()):
    with _lock:
        return [dict(r) for r in conn().execute(sql, args).fetchall()]


def one(sql, args=()):
    r = q(sql, args)
    return r[0] if r else None


def x(sql, args=()):
    with _lock:
        cur = conn().execute(sql, args)
        return cur.lastrowid, cur.rowcount


def audit(user, ip, action, detail=None):
    x("INSERT INTO audit(at,user,ip,action,detail) VALUES(?,?,?,?,?)",
      (pw.now(), user, ip, action, json.dumps(detail, ensure_ascii=False) if detail is not None else None))
    pw.log("audit", user, action, detail if detail is not None else "")


def item_log(item_ids, what, by):
    at = pw.now()
    with _lock:
        conn().executemany("INSERT INTO item_log(item_id,at,what,by) VALUES(?,?,?,?)",
                           [(i, at, what, by) for i in item_ids])


def prune():
    """Sessions that expired, audit and item history older than a year."""
    x("DELETE FROM sessions WHERE expires < ?", (pw.now(),))
    x("DELETE FROM audit WHERE at < date('now','-365 days')")
    x("DELETE FROM item_log WHERE at < date('now','-365 days')")
