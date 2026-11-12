"""Reusable Flask extension for application-layer session context checks.

After the host application authenticates a user, capture a baseline and apply
``@session_lock.protect`` to each protected view. The application remains in
control of login, step-up verification, and its response pages.
"""

import secrets
import json
import hashlib
import hmac
import math
import os
import sqlite3
import time
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from datetime import datetime
from functools import wraps

from flask import abort, g, request, session
from .anomaly import SessionAnomalyDetector, request_features


class InMemorySessionStore:
    """Single-process store for local development; replace for production."""

    def __init__(self):
        self.baselines = {}
        self.events = {}
        self.counters = {}
        self.used_totp_counters = {}
        self.verified_variations = {}
        self.ml_observations = {}
        self._ml_observation_id = 0

    def save_baseline(self, key, baseline):
        self.baselines[key] = baseline

    def get_baseline(self, key):
        return self.baselines.get(key)

    def delete_baseline(self, key):
        self.baselines.pop(key, None)

    def clear_events(self, key):
        self.events[key] = []

    def add_event(self, key, event):
        self.events.setdefault(key, []).append(event)
        self.events[key] = self.events[key][-100:]

    def get_events(self, key):
        return list(self.events.get(key, []))

    def add_ml_observation(self, account_key, features, source, version="sessionlock-context-v1"):
        observations = self.ml_observations.setdefault(account_key, [])
        serialized = json.dumps(features, separators=(",", ":"), allow_nan=False)
        digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        now = time.time()
        for row in observations:
            if row["digest"] == digest and row["version"] == version:
                row["created_at"] = now
                row["source"] = source
                return row["observation_id"]
        self._ml_observation_id += 1
        observations.append({
            "observation_id": self._ml_observation_id,
            "features": serialized,
            "digest": digest,
            "source": source,
            "version": version,
            "created_at": now,
        })
        del observations[:-500]
        return self._ml_observation_id

    def get_ml_observations(self, account_key, limit=500, version="sessionlock-context-v1"):
        cutoff = time.time() - SQLiteSessionStore.EVENT_RETENTION_SECONDS
        all_observations = [
            row for row in self.ml_observations.get(account_key, [])
            if row["created_at"] >= cutoff
        ]
        self.ml_observations[account_key] = all_observations
        all_observations = [
            row for row in self.ml_observations.get(account_key, [])
            if row["version"] == version
        ]
        observations = all_observations[-min(max(int(limit), 1), 500):]
        return [(row["observation_id"], json.loads(row["features"])) for row in observations]

    def get_counter(self, key, name, window_seconds, now=None):
        now = time.time() if now is None else now
        entry = self.counters.get((key, name))
        if not entry or now - entry["started_at"] >= window_seconds:
            self.counters.pop((key, name), None)
            return 0
        return entry["count"]

    def increment_counter(self, key, name, window_seconds, now=None):
        now = time.time() if now is None else now
        count = self.get_counter(key, name, window_seconds, now)
        entry = self.counters.get((key, name))
        started_at = entry["started_at"] if entry else now
        self.counters[(key, name)] = {"count": count + 1, "started_at": started_at}
        return count + 1

    def clear_counter(self, key, name):
        self.counters.pop((key, name), None)

    def consume_totp_counter(self, account_key, counter):
        previous = self.used_totp_counters.get(account_key, -1)
        if counter <= previous:
            return False
        self.used_totp_counters[account_key] = counter
        return True

    def record_verified_variations(self, account_key, signal_names, now=None):
        now = time.time() if now is None else now
        for signal_name in set(signal_names):
            timestamps = self.verified_variations.setdefault(
                (account_key, signal_name), []
            )
            timestamps.append(now)
            del timestamps[:-100]

    def get_familiar_signals(
        self, account_key, min_occurrences=3, window_seconds=30 * 24 * 60 * 60, now=None
    ):
        now = time.time() if now is None else now
        familiar = set()
        for (stored_account, signal_name), timestamps in list(self.verified_variations.items()):
            recent = [stamp for stamp in timestamps if now - stamp <= window_seconds]
            if recent:
                self.verified_variations[(stored_account, signal_name)] = recent
            else:
                self.verified_variations.pop((stored_account, signal_name), None)
            if stored_account == account_key and len(recent) >= min_occurrences:
                familiar.add(signal_name)
        return familiar


class SQLiteSessionStore:
    """SQLite-backed store for local single-machine deployments.

    Each operation opens a short-lived connection, which works with Flask's
    threaded development server and keeps the store independent of app context.
    Events are retained for 30 days, with a 100-event per-session limit and a
    50,000-event total limit. Abandoned baselines are removed after 30 days.
    """

    EVENT_RETENTION_SECONDS = 30 * 24 * 60 * 60
    MAX_TOTAL_EVENTS = 50000
    MAX_TOTAL_VARIATION_OBSERVATIONS = 50000
    MAX_TOTAL_ML_OBSERVATIONS = 50000
    MAX_ACCOUNT_ML_OBSERVATIONS = 500

    def __init__(self, database_path):
        self.database_path = os.fspath(database_path)
        if self.database_path == ":memory:":
            raise ValueError("SQLiteSessionStore requires a file-backed database path.")
        parent = os.path.dirname(os.path.abspath(self.database_path))
        parent_exists = os.path.isdir(parent)
        os.makedirs(parent, exist_ok=True)
        if not parent_exists:
            os.chmod(parent, 0o700)
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_baselines ("
                "session_key TEXT PRIMARY KEY, payload TEXT NOT NULL, "
                "updated_at REAL NOT NULL DEFAULT 0)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_events ("
                "event_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "session_key TEXT NOT NULL, payload TEXT NOT NULL, "
                "created_at REAL NOT NULL DEFAULT 0)"
            )
            # Add timestamps to databases created by earlier prototype versions.
            # Preserve their existing data while giving it a fresh retention window.
            baseline_columns = {
                row[1] for row in connection.execute(
                    "PRAGMA table_info(sessionlock_baselines)"
                ).fetchall()
            }
            if "updated_at" not in baseline_columns:
                connection.execute(
                    "ALTER TABLE sessionlock_baselines ADD COLUMN "
                    "updated_at REAL NOT NULL DEFAULT 0"
                )
            event_columns = {
                row[1] for row in connection.execute(
                    "PRAGMA table_info(sessionlock_events)"
                ).fetchall()
            }
            if "created_at" not in event_columns:
                connection.execute(
                    "ALTER TABLE sessionlock_events ADD COLUMN "
                    "created_at REAL NOT NULL DEFAULT 0"
                )
            migration_time = time.time()
            connection.execute(
                "UPDATE sessionlock_baselines SET updated_at = ? WHERE updated_at = 0",
                (migration_time,),
            )
            connection.execute(
                "UPDATE sessionlock_events SET created_at = ? WHERE created_at = 0",
                (migration_time,),
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_events_session_idx "
                "ON sessionlock_events(session_key, event_id)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_events_created_idx "
                "ON sessionlock_events(created_at, event_id)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_counters ("
                "counter_key TEXT NOT NULL, counter_name TEXT NOT NULL, "
                "count INTEGER NOT NULL, started_at REAL NOT NULL, "
                "PRIMARY KEY(counter_key, counter_name))"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_totp_counters ("
                "account_key TEXT PRIMARY KEY, last_counter INTEGER NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_verified_variations ("
                "account_key TEXT NOT NULL, signal_name TEXT NOT NULL, "
                "verified_at REAL NOT NULL)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_variations_account_idx "
                "ON sessionlock_verified_variations(account_key, signal_name, verified_at)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_ml_observations ("
                "observation_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "account_key TEXT NOT NULL, features TEXT NOT NULL, "
                "feature_hash TEXT NOT NULL, source TEXT NOT NULL, "
                "feature_version TEXT NOT NULL, created_at REAL NOT NULL, "
                "UNIQUE(account_key, feature_version, feature_hash))"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_ml_account_idx "
                "ON sessionlock_ml_observations(account_key, observation_id)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_ml_created_idx "
                "ON sessionlock_ml_observations(created_at, observation_id)"
            )
        os.chmod(self.database_path, 0o600)

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=10)
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def save_baseline(self, key, baseline):
        payload = json.dumps(baseline, separators=(",", ":"))
        now = time.time()
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO sessionlock_baselines(session_key, payload, updated_at) "
                "VALUES (?, ?, ?) ON CONFLICT(session_key) DO UPDATE SET "
                "payload=excluded.payload, updated_at=excluded.updated_at",
                (key, payload, now),
            )

    def get_baseline(self, key):
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM sessionlock_baselines WHERE session_key = ?",
                (key,),
            ).fetchone()
        return json.loads(row[0]) if row else None

    def delete_baseline(self, key):
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM sessionlock_baselines WHERE session_key = ?", (key,)
            )

    def clear_events(self, key):
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM sessionlock_events WHERE session_key = ?", (key,)
            )

    def add_event(self, key, event):
        payload = json.dumps(event, separators=(",", ":"))
        now = time.time()
        retention_cutoff = now - self.EVENT_RETENTION_SECONDS
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO sessionlock_events(session_key, payload, created_at) "
                "VALUES (?, ?, ?)",
                (key, payload, now),
            )
            connection.execute(
                "DELETE FROM sessionlock_events WHERE session_key = ? AND event_id NOT IN "
                "(SELECT event_id FROM sessionlock_events WHERE session_key = ? "
                "ORDER BY event_id DESC LIMIT 100)",
                (key, key),
            )
            # Sessions expire in hours, so month-old baselines are abandoned.
            # Bound event history both by age and in total, even if a local demo
            # is left running for a long time.
            connection.execute(
                "DELETE FROM sessionlock_baselines WHERE updated_at < ?",
                (retention_cutoff,),
            )
            connection.execute(
                "DELETE FROM sessionlock_events WHERE created_at < ?",
                (retention_cutoff,),
            )
            count = connection.execute(
                "SELECT COUNT(*) FROM sessionlock_events"
            ).fetchone()[0]
            if count > self.MAX_TOTAL_EVENTS:
                connection.execute(
                    "DELETE FROM sessionlock_events WHERE event_id IN "
                    "(SELECT event_id FROM sessionlock_events "
                    "ORDER BY event_id ASC LIMIT ?)",
                    (count - self.MAX_TOTAL_EVENTS,),
                )

    def get_events(self, key):
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT payload FROM sessionlock_events WHERE session_key = ? "
                "ORDER BY event_id DESC LIMIT 100",
                (key,),
            ).fetchall()
        return [json.loads(row[0]) for row in reversed(rows)]

    def add_ml_observation(self, account_key, features, source, version="sessionlock-context-v1"):
        """Persist a bounded, hashed-key, privacy-minimized feature vector."""
        payload = json.dumps(features, separators=(",", ":"), allow_nan=False)
        feature_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        now = time.time()
        cutoff = now - self.EVENT_RETENTION_SECONDS
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO sessionlock_ml_observations "
                "(account_key, features, feature_hash, source, feature_version, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(account_key, feature_version, feature_hash) "
                "DO UPDATE SET source=excluded.source, created_at=excluded.created_at",
                (account_key, payload, feature_hash, source, version, now),
            )
            connection.execute(
                "DELETE FROM sessionlock_ml_observations WHERE created_at < ?", (cutoff,)
            )
            connection.execute(
                "DELETE FROM sessionlock_ml_observations WHERE account_key = ? "
                "AND observation_id NOT IN (SELECT observation_id "
                "FROM sessionlock_ml_observations WHERE account_key = ? "
                "ORDER BY observation_id DESC LIMIT ?)",
                (account_key, account_key, self.MAX_ACCOUNT_ML_OBSERVATIONS),
            )
            count = connection.execute(
                "SELECT COUNT(*) FROM sessionlock_ml_observations"
            ).fetchone()[0]
            if count > self.MAX_TOTAL_ML_OBSERVATIONS:
                connection.execute(
                    "DELETE FROM sessionlock_ml_observations WHERE observation_id IN "
                    "(SELECT observation_id FROM sessionlock_ml_observations "
                    "ORDER BY created_at ASC, observation_id ASC LIMIT ?)",
                    (count - self.MAX_TOTAL_ML_OBSERVATIONS,),
                )
            row = connection.execute(
                "SELECT observation_id FROM sessionlock_ml_observations "
                "WHERE account_key = ? AND feature_version = ? AND feature_hash = ?",
                (account_key, version, feature_hash),
            ).fetchone()
        return row[0] if row else None

    def get_ml_observations(self, account_key, limit=500, version="sessionlock-context-v1"):
        limit = min(max(int(limit), 1), self.MAX_ACCOUNT_ML_OBSERVATIONS)
        cutoff = time.time() - self.EVENT_RETENTION_SECONDS
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM sessionlock_ml_observations WHERE created_at < ?", (cutoff,)
            )
            rows = connection.execute(
                "SELECT observation_id, features FROM sessionlock_ml_observations "
                "WHERE account_key = ? AND feature_version = ? "
                "ORDER BY observation_id DESC LIMIT ?",
                (account_key, version, limit),
            ).fetchall()
        return [(row[0], json.loads(row[1])) for row in reversed(rows)]

    def get_counter(self, key, name, window_seconds, now=None):
        now = time.time() if now is None else now
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT count, started_at FROM sessionlock_counters "
                "WHERE counter_key = ? AND counter_name = ?",
                (key, name),
            ).fetchone()
            if not row or now - row[1] >= window_seconds:
                connection.execute(
                    "DELETE FROM sessionlock_counters WHERE counter_key = ? AND counter_name = ?",
                    (key, name),
                )
                return 0
            return row[0]

    def increment_counter(self, key, name, window_seconds, now=None):
        now = time.time() if now is None else now
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT count, started_at FROM sessionlock_counters "
                "WHERE counter_key = ? AND counter_name = ?",
                (key, name),
            ).fetchone()
            if not row or now - row[1] >= window_seconds:
                count, started_at = 0, now
            else:
                count, started_at = row[0], row[1]
            count += 1
            connection.execute(
                "INSERT INTO sessionlock_counters(counter_key, counter_name, count, started_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(counter_key, counter_name) DO UPDATE SET "
                "count=excluded.count, started_at=excluded.started_at",
                (key, name, count, started_at),
            )
            return count

    def clear_counter(self, key, name):
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM sessionlock_counters WHERE counter_key = ? AND counter_name = ?",
                (key, name),
            )

    def consume_totp_counter(self, account_key, counter):
        """Atomically accept each account's TOTP time-step at most once."""
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT last_counter FROM sessionlock_totp_counters WHERE account_key = ?",
                (account_key,),
            ).fetchone()
            if row and counter <= row[0]:
                return False
            connection.execute(
                "INSERT INTO sessionlock_totp_counters(account_key, last_counter) VALUES (?, ?) "
                "ON CONFLICT(account_key) DO UPDATE SET last_counter=excluded.last_counter",
                (account_key, counter),
            )
            return True

    def record_verified_variations(self, account_key, signal_names, now=None):
        now = time.time() if now is None else now
        rows = [(account_key, signal_name, now) for signal_name in set(signal_names)]
        if not rows:
            return
        with self._connect() as connection:
            connection.executemany(
                "INSERT INTO sessionlock_verified_variations "
                "(account_key, signal_name, verified_at) VALUES (?, ?, ?)",
                rows,
            )
            connection.execute(
                "DELETE FROM sessionlock_verified_variations WHERE verified_at < ?",
                (now - self.EVENT_RETENTION_SECONDS,),
            )
            count = connection.execute(
                "SELECT COUNT(*) FROM sessionlock_verified_variations"
            ).fetchone()[0]
            if count > self.MAX_TOTAL_VARIATION_OBSERVATIONS:
                connection.execute(
                    "DELETE FROM sessionlock_verified_variations WHERE rowid IN "
                    "(SELECT rowid FROM sessionlock_verified_variations "
                    "ORDER BY verified_at ASC LIMIT ?)",
                    (count - self.MAX_TOTAL_VARIATION_OBSERVATIONS,),
                )

    def get_familiar_signals(
        self, account_key, min_occurrences=3, window_seconds=30 * 24 * 60 * 60, now=None
    ):
        now = time.time() if now is None else now
        cutoff = now - window_seconds
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM sessionlock_verified_variations WHERE verified_at < ?",
                (cutoff,),
            )
            rows = connection.execute(
                "SELECT signal_name FROM sessionlock_verified_variations "
                "WHERE account_key = ? AND verified_at >= ? "
                "GROUP BY signal_name HAVING COUNT(*) >= ?",
                (account_key, cutoff, min_occurrences),
            ).fetchall()
        return {row[0] for row in rows}


def load_or_create_local_secret_key(path, environment_variable):
    """Load or create a mode-0600 Flask key for a local sample application."""
    configured = os.environ.get(environment_variable)
    if configured:
        return configured

    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    os.chmod(parent, 0o700)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        os.chmod(path, 0o600)
        with open(path, "r", encoding="ascii") as secret_file:
            key = secret_file.read().strip()
        if not key:
            raise ValueError("The local secret-key file is empty: " + path)
        return key

    key = secrets.token_hex(32)
    try:
        os.write(descriptor, key.encode("ascii"))
    finally:
        os.close(descriptor)
    return key


class SessionLock:
    """Flask extension for baseline capture and adaptive request decisions."""

    def __init__(
        self,
        app=None,
        store=None,
        weights=None,
        thresholds=None,
        context_provider=None,
        signal_labels=None,
        step_up_on_change=None,
    ):
        self.app = None
        self.store = store if store is not None else InMemorySessionStore()
        self.anomaly_detector = SessionAnomalyDetector(self.store)
        configured_weights = (
            {"ip": 0.60, "user_agent": 0.40} if weights is None else weights
        )
        if not isinstance(configured_weights, Mapping) or not configured_weights or any(
            not isinstance(signal, str)
            or not signal
            or isinstance(weight, bool)
            or not isinstance(weight, (int, float))
            or not math.isfinite(weight)
            or weight < 0
            for signal, weight in configured_weights.items()
        ):
            raise ValueError("Signal weights must be non-negative numbers.")
        weight_total = sum(configured_weights.values())
        if not math.isfinite(weight_total) or weight_total <= 0:
            raise ValueError("At least one signal must have a positive weight.")
        self.weights = {
            signal: weight / weight_total
            for signal, weight in configured_weights.items()
        }
        self.thresholds = dict(
            {"allow_below": 0.30, "step_up_below": 0.70}
            if thresholds is None
            else thresholds
        )
        allow_below = self.thresholds.get("allow_below")
        step_up_below = self.thresholds.get("step_up_below")
        if not (
            isinstance(allow_below, (int, float))
            and not isinstance(allow_below, bool)
            and isinstance(step_up_below, (int, float))
            and not isinstance(step_up_below, bool)
            and math.isfinite(allow_below)
            and math.isfinite(step_up_below)
            and 0 <= allow_below < step_up_below <= 1
        ):
            raise ValueError("Thresholds must satisfy 0 <= allow_below < step_up_below <= 1.")
        self.context_provider = context_provider
        if step_up_on_change is None:
            step_up_signals = ()
        elif isinstance(step_up_on_change, (str, bytes)) or not isinstance(
            step_up_on_change, Iterable
        ):
            raise ValueError("step_up_on_change must be an iterable of signal names.")
        else:
            step_up_signals = tuple(step_up_on_change)
        if any(not isinstance(signal, str) or not signal for signal in step_up_signals):
            raise ValueError("step_up_on_change must contain non-empty signal names.")
        self.step_up_on_change = frozenset(step_up_signals)
        self.signal_labels = signal_labels or {
            "ip": "Network address",
            "user_agent": "Browser User-Agent",
        }
        if app is not None:
            self.init_app(app)

    def init_app(self, app):
        """Register the extension on a Flask application."""
        self.app = app
        app.extensions["sessionlock"] = self
        return self

    def get_client_context(self, flask_request):
        """Collect current signals, using the host app's provider if supplied."""
        if self.context_provider is not None:
            context = self.context_provider(flask_request)
        else:
            context = {
                "ip": flask_request.remote_addr or "Unavailable",
                "user_agent": flask_request.headers.get("User-Agent", "Unknown"),
            }
        if not isinstance(context, Mapping):
            raise TypeError("context_provider must return a mapping of signal names to values.")
        context = dict(context)
        required_signals = set(self.weights) | set(self.step_up_on_change)
        missing_signals = required_signals - set(context)
        if missing_signals:
            names = ", ".join(sorted(missing_signals))
            raise ValueError("context_provider did not return configured signal(s): " + names)
        try:
            json.dumps(context)
        except (TypeError, ValueError) as error:
            raise ValueError("Context signal values must be JSON serializable.") from error
        return context

    @staticmethod
    def session_key(flask_session):
        """Use an opaque unique id per browser session, never an account identifier."""
        key = flask_session.get("sessionlock_id")
        if not key:
            key = secrets.token_urlsafe(24)
            flask_session["sessionlock_id"] = key
        return key

    def create_baseline(self, flask_request, flask_session):
        """Capture the initial context after the host app authenticates."""
        if not flask_session.get("sessionlock_id"):
            flask_session["sessionlock_id"] = secrets.token_urlsafe(16)
        key = self.session_key(flask_session)
        context = self.get_client_context(flask_request)
        self.store.save_baseline(key, {"context": context, "created_at": time.time()})
        account = flask_session.get("username")
        if account:
            self.anomaly_detector.record(
                self._account_profile_key(account),
                request_features(flask_request, context, context),
                "authenticator_verified_login",
            )
        self.store.clear_events(key)
        self._event(key, "Baseline captured", "Initial browser and network context recorded.", "neutral")
        return context

    def accept_context_after_step_up(self, flask_request, flask_session):
        """Refresh the baseline after the host app verifies the user."""
        key = self.session_key(flask_session)
        context = self.get_client_context(flask_request)
        previous = self.store.get_baseline(key)
        account = flask_session.get("username")
        if previous and account and hasattr(self.store, "record_verified_variations"):
            changed = [
                signal
                for signal in set(self.weights) | set(self.step_up_on_change)
                if previous["context"].get(signal) != context.get(signal)
            ]
            if changed:
                account_key = self._account_profile_key(account)
                self.store.record_verified_variations(account_key, changed)
        if previous and account:
            self.anomaly_detector.record(
                self._account_profile_key(account),
                request_features(flask_request, context, previous["context"]),
                "authenticator_verified_step_up",
            )
        flask_session["sessionlock_step_up_verified_at"] = time.time()
        self.store.save_baseline(key, {"context": context, "created_at": time.time()})
        self._event(
            key,
            "Step-up verified",
            "The host application verified the user and refreshed session context.",
            "allow",
        )
        return context

    def check_request(self, flask_request, flask_session):
        """Compare the current request with the captured baseline."""
        key = self.session_key(flask_session)
        baseline = self.store.get_baseline(key)
        current = self.get_client_context(flask_request)
        if not baseline:
            configured_signals = list(dict.fromkeys(
                list(self.weights) + sorted(self.step_up_on_change)
            ))
            signal_details = [
                {
                    "key": signal,
                    "label": self.signal_labels.get(signal, signal.replace("_", " ").title()),
                    "baseline": "Unavailable",
                    "current": current.get(signal),
                    "weight": self.weights.get(signal, 0.0),
                    "changed": True,
                    "contribution": self.weights.get(signal, 0.0),
                    "requires_step_up": signal in self.step_up_on_change,
                }
                for signal in configured_signals
            ]
            return {
                "decision": "REVOKE", "risk": "HIGH", "score": 1.0,
                "reason": "No baseline is available for this session.",
                "baseline": {signal: "Unavailable" for signal in configured_signals},
                "current": current, "changes": ["Baseline unavailable"],
                "signal_details": signal_details,
                "signal_count": len(signal_details),
                "signal_matches": 0,
                "observed_score": 1.0,
                "familiar_signals": [],
                "thresholds": dict(self.thresholds),
                "ml": {
                    "status": "no_baseline", "model": "Isolation Forest",
                    "sample_count": 0, "minimum_samples": 30,
                    "score": None, "percentile": None, "anomalous": False,
                },
            }

        account = flask_session.get("username")
        familiar_signals = set()
        if account and hasattr(self.store, "get_familiar_signals"):
            account_key = self._account_profile_key(account)
            familiar_signals = self.store.get_familiar_signals(account_key)
        signal_details = []
        configured_signals = list(dict.fromkeys(
            list(self.weights) + sorted(self.step_up_on_change)
        ))
        for signal in configured_signals:
            weight = self.weights.get(signal, 0.0)
            baseline_value = baseline["context"].get(signal)
            current_value = current.get(signal)
            changed = baseline_value != current_value
            signal_details.append({
                "key": signal,
                "label": self.signal_labels.get(signal, signal.replace("_", " ").title()),
                "baseline": baseline_value,
                "current": current_value,
                "weight": weight,
                "changed": changed,
                "contribution": weight if changed else 0.0,
                "effective_contribution": (
                    weight if changed and signal not in familiar_signals else 0.0
                ),
                "familiar": changed and signal in familiar_signals,
                "requires_step_up": signal in self.step_up_on_change,
            })
        observed_score = sum(item["contribution"] for item in signal_details)
        score = sum(item["effective_contribution"] for item in signal_details)
        decision = self.get_decision(score)
        changes = [item["label"] + " changed" for item in signal_details if item["changed"]]
        familiar_changes = [item for item in signal_details if item["familiar"]]
        policy_changes = [
            item["label"]
            for item in signal_details
            if item["changed"] and item["requires_step_up"]
        ]
        if policy_changes and decision == "ALLOW":
            decision = "STEP_UP"
        # Repeatedly OTP-verified variation can reduce the measured drift for
        # this account, but it never turns a changed signal into silent access.
        if familiar_changes and decision == "ALLOW":
            decision = "STEP_UP"
        risk = self.get_risk_level(score)
        if (policy_changes or familiar_changes) and risk == "LOW":
            risk = "MEDIUM"
        if not changes:
            reason = "Context matches the captured baseline."
        elif decision == "REVOKE":
            reason = "Configured drift reached the revoke threshold: " + ", ".join(changes) + "."
        elif policy_changes:
            reason = "Changed " + ", ".join(policy_changes) + "; recent authenticator verification is required."
        elif familiar_changes:
            reason = (
                "Previously verified context variation was recognized for this account; "
                "fresh authenticator verification is still required."
            )
        else:
            reason = "One or more observed context signals differ from the baseline."

        ml_result = {
            "status": "not_scored",
            "model": "Isolation Forest",
            "sample_count": 0,
            "minimum_samples": 30,
            "score": None,
            "percentile": None,
            "anomalous": False,
            "threshold_percentile": 5,
            "source": "This account's locally observed accepted requests",
        }
        if account:
            account_key = self._account_profile_key(account)
            vector = request_features(flask_request, current, baseline["context"])
            if decision == "ALLOW":
                ml_result = self.anomaly_detector.assess(account_key, vector)
                if ml_result.get("anomalous"):
                    decision = "STEP_UP"
                    risk = "MEDIUM" if risk == "LOW" else risk
                    reason = (
                        "The local anomaly model found this request unusual for the learned "
                        "account profile (below its fifth-percentile reference); fresh "
                        "authenticator verification is required."
                    )
                else:
                    self.anomaly_detector.record(account_key, vector, "accepted_request")
                    if ml_result.get("status") == "learning":
                        if hasattr(self.store, "get_ml_observations"):
                            ml_result["sample_count"] = len(
                                self.store.get_ml_observations(account_key, 500)
                            )
            else:
                if hasattr(self.store, "get_ml_observations"):
                    ml_result["sample_count"] = len(
                        self.store.get_ml_observations(account_key, 500)
                    )

        event_detail = "No context change detected." if not changes else " · ".join(changes)
        if ml_result.get("anomalous"):
            event_detail = (
                "Isolation Forest marked the request below the account profile's "
                "fifth-percentile reference; step-up required."
            )
        self._event(
            key,
            "Request evaluated",
            event_detail,
            "allow" if decision == "ALLOW" else "step" if decision == "STEP_UP" else "revoke",
        )
        return {
            "decision": decision,
            "risk": risk,
            "score": score,
            "observed_score": observed_score,
            "familiar_signals": [item["key"] for item in familiar_changes],
            "baseline": baseline["context"],
            "current": current,
            "changes": changes,
            "signal_details": signal_details,
            "signal_count": len(signal_details),
            "signal_matches": len(signal_details) - len(changes),
            "thresholds": dict(self.thresholds),
            "reason": reason,
            "ml": ml_result,
        }

    def calculate_drift(self, baseline, current):
        score = sum(
            self.weights[signal]
            for signal in self.weights
            if baseline.get(signal) != current.get(signal)
        )
        return min(max(score, 0.0), 1.0)

    def _account_profile_key(self, account):
        account_bytes = str(account).encode("utf-8")
        app_key = getattr(self.app, "secret_key", None) if self.app is not None else None
        if isinstance(app_key, str):
            app_key = app_key.encode("utf-8")
        if isinstance(app_key, bytes) and app_key:
            return hmac.new(app_key, account_bytes, hashlib.sha256).hexdigest()
        # Standalone extension tests may not attach a Flask app. Production and
        # host-app usage derive this key from Flask's private signing secret.
        return hashlib.sha256(account_bytes).hexdigest()

    def get_risk_level(self, score):
        if score < self.thresholds["allow_below"]:
            return "LOW"
        if score < self.thresholds["step_up_below"]:
            return "MEDIUM"
        return "HIGH"

    def get_decision(self, score):
        if score < self.thresholds["allow_below"]:
            return "ALLOW"
        if score < self.thresholds["step_up_below"]:
            return "STEP_UP"
        return "REVOKE"

    def record_decision(self, flask_session, result):
        self._event(self.session_key(flask_session), "Session revoked", result.get("reason", "High context drift."), "revoke")

    def clear_baseline(self, flask_session):
        self.store.delete_baseline(self.session_key(flask_session))

    def get_events(self, flask_session):
        return list(reversed(self.store.get_events(self.session_key(flask_session))))

    def record_event(self, flask_session, title, detail, tone="neutral"):
        """Record a host-application security event without exposing session keys."""
        self._event(self.session_key(flask_session), title, detail, tone)

    def _event(self, key, title, detail, tone):
        now = datetime.now().astimezone()
        self.store.add_event(key, {
            "title": title,
            "detail": detail,
            "tone": tone,
            "time": now.strftime("%H:%M:%S"),
            "timestamp": now.isoformat(timespec="seconds"),
        })

    @staticmethod
    def has_recent_step_up(flask_session, max_age_seconds, now=None):
        """Return whether this session passed step-up within the requested window."""
        verified_at = flask_session.get("sessionlock_step_up_verified_at")
        if not isinstance(verified_at, (int, float)) or isinstance(verified_at, bool):
            return False
        now = time.time() if now is None else now
        age = now - verified_at
        return 0 <= age < max_age_seconds

    def protect(
        self,
        view=None,
        *,
        on_step_up=None,
        on_revoke=None,
        require_recent_step_up_seconds=None,
    ):
        """Protect a Flask view and expose its decision as ``g.sessionlock``.

        The host app owns authentication and the verification mechanism.
        Optional callbacks receive the result and may return a Flask response.
        Without a callback, non-ALLOW decisions return HTTP 403.
        """
        if require_recent_step_up_seconds is not None and (
            isinstance(require_recent_step_up_seconds, bool)
            or not isinstance(require_recent_step_up_seconds, (int, float))
            or not math.isfinite(require_recent_step_up_seconds)
            or require_recent_step_up_seconds <= 0
        ):
            raise ValueError("require_recent_step_up_seconds must be a positive number.")

        def decorate(protected_view):
            @wraps(protected_view)
            def wrapped(*args, **kwargs):
                result = self.check_request(request, session)
                if result["decision"] != "REVOKE" and require_recent_step_up_seconds:
                    if not self.has_recent_step_up(session, require_recent_step_up_seconds):
                        if result["decision"] == "ALLOW":
                            result = dict(result)
                            result.update(
                                decision="STEP_UP",
                                risk="MEDIUM",
                                reason="This sensitive action requires recent authenticator verification.",
                                challenge_type="sensitive_action",
                            )
                g.sessionlock = result
                if result["decision"] == "STEP_UP":
                    self._event(self.session_key(session), "Step-up required", result["reason"], "step")
                    if on_step_up is not None:
                        session["sessionlock_step_up_return_to"] = request.path
                        return on_step_up(result)
                    abort(403, description="ContextLatch requires additional verification.")
                if result["decision"] == "REVOKE":
                    self.record_decision(session, result)
                    self.clear_baseline(session)
                    session.clear()
                    if on_revoke is not None:
                        return on_revoke(result)
                    abort(403, description="ContextLatch revoked this session.")
                return protected_view(*args, **kwargs)
            return wrapped

        return decorate(view) if view is not None else decorate


# New public product name; keep SessionLock for integrations using the old API.
ContextLatch = SessionLock
