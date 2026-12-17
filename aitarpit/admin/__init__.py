"""Admin surface: token-protected admin API (M0) and Web UI (M5).

Always served on its own listener (default 127.0.0.1:8443), never on the decoy.
Follows the PCB application design system backend contract: API envelope,
``check_json_data`` decorator, single-return routes delegating to the engine.
"""

from __future__ import annotations

import hmac
import math
import secrets
import threading
import time
from collections import deque
from datetime import timedelta
from functools import wraps
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

from flask import Flask, redirect, render_template, request, session, url_for

from aitarpit import __version__
from aitarpit.admin.engine import AdminEngine

TOKEN_HEADER = "X-Admin-Token"
# Cookie-authenticated state-changing calls must carry this header. A cross-origin page
# cannot add a custom header without a CORS preflight the admin app never grants, so a
# same-site page (e.g. another port on localhost) cannot forge them (CSRF).
CSRF_HEADER = "X-Requested-With"
CSRF_VALUE = "aitarpit-admin"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
WILDCARD_HOSTS = frozenset({"", "*", "0.0.0.0", "::"})
# Idle lifetime of the admin session cookie (refreshed on every request, enforced
# server-side by the signed timestamp).
SESSION_LIFETIME = timedelta(hours=8)
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 60.0
PUBLIC_PATHS = frozenset({"/admin/login", "/admin/logout"})


class LoginThrottle:
    """Global failed-login limiter for the admin sign-in form.

    After ``max_failures`` failures within ``window`` seconds, further attempts are
    refused until the oldest failure ages out of the window.
    """

    def __init__(self, max_failures: int = LOGIN_MAX_FAILURES, window: float = LOGIN_WINDOW_SECONDS,
                 clock: Callable[[], float] = time.monotonic) -> None:
        """Create the throttle.

        Args:
            max_failures: Failures tolerated inside the window.
            window: Sliding window length in seconds.
            clock: Monotonic time source (injectable for tests).
        """
        self.max_failures = max_failures
        self.window = window
        self._clock = clock
        self._failures: deque[float] = deque()
        self._lock = threading.Lock()

    def _prune(self, now: float) -> None:
        while self._failures and now - self._failures[0] >= self.window:
            self._failures.popleft()

    def retry_after(self) -> int:
        """Seconds to wait before another attempt is accepted.

        Returns:
            0 when an attempt is allowed, otherwise the whole seconds left.
        """
        with self._lock:
            now = self._clock()
            self._prune(now)
            blocked = len(self._failures) >= self.max_failures
            wait = math.ceil(self.window - (now - self._failures[0])) if blocked else 0
        return wait

    def record_failure(self) -> None:
        """Record one failed sign-in attempt."""
        with self._lock:
            self._failures.append(self._clock())

    def reset(self) -> None:
        """Forget every recorded failure (after a successful sign-in)."""
        with self._lock:
            self._failures.clear()


def _normalize_host(name: str) -> str:
    return name.strip().strip("[]").lower()


def allowed_host_names(bind_host: str | None = None, extra: Iterable[str] = ()) -> frozenset[str]:
    """Return the ``Host`` header names the admin UI accepts.

    Args:
        bind_host: The configured admin bind host; ignored when it is a wildcard.
        extra: Additional names from ``admin.allowed_hosts`` (LAN IP, DNS name, proxy name).

    Returns:
        Loopback names plus the non-wildcard configured names, normalized to lower case.
    """
    names = {_normalize_host(name) for name in (bind_host or "", *extra)}
    return LOOPBACK_HOSTS | frozenset(names - WILDCARD_HOSTS)


def is_safe_next(value: str | None) -> bool:
    """Tell whether a post-login redirect target stays inside the admin UI.

    Rejects control characters (browsers strip tabs/newlines, turning ``/\\t/evil`` into
    ``//evil``), backslashes, any scheme or host, and paths outside ``/admin/``.

    Args:
        value: The ``next`` parameter.

    Returns:
        True when the value is a local ``/admin/...`` path.
    """
    text = value or ""
    clean = bool(text) and "\\" not in text and all(32 < ord(c) != 127 for c in text)
    parts = urlsplit(text) if clean else None
    return bool(parts) and not parts.scheme and not parts.netloc and parts.path.startswith("/admin/")


def make_api_response(status: bool = True, message: str = "", data: dict | None = None,
                      status_code: int = 200, reflect_status: bool = False) -> Any:
    """Build the standard API envelope.

    Args:
        status: True on success.
        message: User-facing error message, empty on success.
        data: Result payload.
        status_code: HTTP status code, mirrored into the body.
        reflect_status: When True, return (body, status_code) so Flask sets the HTTP status.

    Returns:
        The response dict, or a (dict, int) tuple when reflect_status is True.
    """
    response = {
        "status": status,
        "status_code": status_code,
        "message": message,
        "data": data if data is not None else {},
    }
    return (response, status_code) if reflect_status else response


def check_json_data(f: Callable) -> Callable:
    """Parse the JSON request body and pass it as the first argument.

    Args:
        f: The view function.

    Returns:
        The decorated view; it returns a 400 envelope when the body is not valid JSON.
    """
    @wraps(f)
    def decorator(*args: Any, **kwargs: Any) -> Any:
        try:
            json_data = request.get_json(force=True, silent=False) if request.data else {}
            result = f(json_data or {}, *args, **kwargs)
        except Exception:
            result = make_api_response(False, "Wrong request format", {}, 400, True)
        return result

    return decorator


def _engine_response(outcome: tuple, fail_code: int = 422) -> Any:
    """Wrap an engine tuple in the API envelope.

    Args:
        outcome: (result, message, data) from the engine.
        fail_code: HTTP status used when result is False.

    Returns:
        A (dict, int) tuple for Flask.
    """
    (result, message, data) = outcome
    return make_api_response(result, message, data if result else {}, 200 if result else fail_code, True)


def create_admin_app(ctx, token: str, host: str | None = None, allowed_hosts: Iterable[str] = ()) -> Flask:
    """Build the admin Flask application.

    Two ways to authenticate: API clients present the token on every call
    (``Authorization: Bearer <token>`` or ``X-Admin-Token``); browsers sign in once at
    ``/admin/login`` and get an HttpOnly, SameSite=Strict session cookie. Requests
    without a valid token are also checked against the accepted ``Host`` names (DNS
    rebinding), and cookie-authenticated state-changing calls need ``CSRF_HEADER``.

    Args:
        ctx: The TarpitContext.
        token: The admin token.
        host: The configured admin bind host, accepted as a Host name unless a wildcard.
        allowed_hosts: Extra accepted Host names (``admin.allowed_hosts``).

    Returns:
        The Flask app serving the admin surface.
    """
    app = Flask("aitarpit.admin")
    # Loopback admin UI: never cache templates or static assets, so edits to the
    # pages/CSS/JS show up on a plain reload without restarting the server.
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
    app.config["TARPIT_CTX"] = ctx
    # A fresh key per process: every browser session ends when the honeypot restarts.
    app.secret_key = secrets.token_bytes(32)
    app.config.update(
        SESSION_COOKIE_NAME="aitarpit_admin",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        PERMANENT_SESSION_LIFETIME=SESSION_LIFETIME,
    )
    engine = AdminEngine(ctx)
    app.config["TARPIT_ENGINE"] = engine
    throttle = LoginThrottle()
    app.config["TARPIT_LOGIN_THROTTLE"] = throttle
    accepted_hosts = allowed_host_names(host, allowed_hosts)
    app.context_processor(lambda: {"version": __version__})

    def _token_matches(candidate: str) -> bool:
        return bool(candidate) and hmac.compare_digest(candidate.encode(), token.encode())

    def _presented_token() -> str:
        auth = request.headers.get("Authorization", "")
        value = auth[7:] if auth.lower().startswith("bearer ") else request.headers.get(TOKEN_HEADER, "")
        return value.strip()

    def _request_hostname() -> str:
        try:
            name = urlsplit("//" + request.host).hostname or ""
        except ValueError:
            name = ""
        return name.lower()

    def _deny(message: str, status: int = 403) -> Any:
        is_api = request.path.startswith("/api/")
        return make_api_response(False, message, {}, status, True) if is_api else (message, status)

    def _session_denial() -> Any:
        result = None
        if not session.get("admin_authenticated"):
            wants_page = not request.path.startswith("/api/") and request.method in SAFE_METHODS
            next_path = request.full_path if request.query_string else request.path
            result = redirect(url_for("admin_login", next=next_path)) if wants_page else _deny("Forbidden")
        elif request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != CSRF_VALUE:
            result = _deny("Forbidden: missing CSRF header")
        return result

    @app.before_request
    def _guard() -> Any:
        # A valid token is proof enough (API clients, the test tool, any Host name).
        # Everything else is browser traffic: check the Host name (DNS rebinding),
        # then the session cookie and, for state changes, the CSRF header.
        result = None
        if not _token_matches(_presented_token()):
            if _request_hostname() not in accepted_hosts:
                result = _deny("Forbidden host")
            elif request.path not in PUBLIC_PATHS and not request.path.startswith("/static/"):
                result = _session_denial()
        return result

    def _login_page(error: str, next_path: str, status: int) -> Any:
        return render_template("app/login.html", error=error, next=next_path), status

    def _login_attempt(next_path: str) -> Any:
        candidate = (request.form.get("token") or "").strip()
        wait = throttle.retry_after()
        if wait:
            result = _login_page(f"Too many failed attempts. Retry in {wait} s.", next_path, 429)
        elif _token_matches(candidate):
            throttle.reset()
            session.clear()
            session.permanent = True
            session["admin_authenticated"] = True
            result = redirect(next_path if is_safe_next(next_path) else url_for("admin_dashboard"))
        else:
            throttle.record_failure()
            result = _login_page("Invalid admin token.", next_path, 403)
        return result

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login() -> Any:
        """Show the sign-in form, or exchange the admin token for a session cookie.

        Returns:
            The form, a redirect on success, 403 on a bad token, 429 when throttled.
        """
        next_path = request.values.get("next", "")
        return _login_attempt(next_path) if request.method == "POST" else _login_page("", next_path, 200)

    @app.post("/admin/logout")
    def admin_logout() -> Any:
        """Clear the admin session cookie.

        Returns:
            A redirect to the sign-in page.
        """
        session.clear()
        return redirect(url_for("admin_login"))

    @app.get("/api/admin/health")
    def api_admin_health() -> Any:
        """Liveness probe.

        Returns:
            The API envelope.
        """
        return _engine_response(engine.health({}))

    @app.get("/api/admin/status")
    def api_admin_status() -> Any:
        """Global status.

        Returns:
            The API envelope.
        """
        return _engine_response(engine.status(dict(request.args)))

    @app.get("/api/admin/sessions")
    def api_admin_sessions() -> Any:
        """Session list.

        Returns:
            The API envelope.
        """
        return _engine_response(engine.sessions(dict(request.args)))

    @app.get("/api/admin/sessions/<sid>")
    def api_admin_session(sid: str) -> Any:
        """One session in detail.

        Args:
            sid: Session id.

        Returns:
            The API envelope.
        """
        return _engine_response(engine.session({"id": sid}), 404)

    @app.get("/api/admin/events")
    def api_admin_events() -> Any:
        """Event list.

        Returns:
            The API envelope.
        """
        return _engine_response(engine.events(dict(request.args)))

    @app.get("/api/admin/database")
    def api_admin_database() -> Any:
        """Database size and per-element row counts.

        Returns:
            The API envelope with the database metrics.
        """
        return _engine_response(engine.database(dict(request.args)))

    @app.post("/api/admin/database/delete")
    @check_json_data
    def api_admin_database_delete(json_data: dict) -> Any:
        """Delete stored elements of one type older than a cutoff timestamp.

        Args:
            json_data: 'element' and 'cutoff' (epoch seconds).

        Returns:
            The API envelope with the per-table delete counts.
        """
        return _engine_response(engine.database_delete(json_data))

    @app.post("/api/admin/database/reset")
    @check_json_data
    def api_admin_database_reset(json_data: dict) -> Any:
        """Delete every stored record (keeps the schema).

        Args:
            json_data: Unused.

        Returns:
            The API envelope with the per-element delete counts.
        """
        return _engine_response(engine.database_reset(json_data))

    @app.get("/api/admin/config")
    def api_admin_config_get() -> Any:
        """Return the active configuration.

        Returns:
            The API envelope with the config.
        """
        return _engine_response(engine.config_get(dict(request.args)))

    @app.post("/api/admin/config/validate")
    @check_json_data
    def api_admin_config_validate(json_data: dict) -> Any:
        """Validate a candidate configuration.

        Args:
            json_data: The candidate config.

        Returns:
            The API envelope (data.errors on failure).
        """
        return _engine_response(engine.config_validate(json_data))

    @app.put("/api/admin/config")
    @check_json_data
    def api_admin_config_save(json_data: dict) -> Any:
        """Validate and persist the configuration.

        Args:
            json_data: The full config to write.

        Returns:
            The API envelope.
        """
        return _engine_response(engine.config_save(json_data))

    @app.post("/api/admin/report")
    @check_json_data
    def api_admin_report(json_data: dict) -> Any:
        """Build an activity report.

        Args:
            json_data: Optional 'since' and 'format' (text|json|csv|html).

        Returns:
            The API envelope with the report.
        """
        return _engine_response(engine.report(json_data))

    @app.post("/api/admin/testalert")
    @check_json_data
    def api_admin_testalert(json_data: dict) -> Any:
        """Send a test alert to every sink.

        Args:
            json_data: Optional 'severity' and 'message'.

        Returns:
            The API envelope.
        """
        return _engine_response(engine.testalert(json_data))

    # ------------------------------------------------------------------ Web UI pages
    def _page(name: str) -> Any:
        return render_template(f"app/{name}.html")

    @app.get("/")
    @app.get("/admin/")
    def admin_root() -> Any:
        """Redirect the root (and ``/admin/``) to the dashboard.

        Returns:
            A redirect response.
        """
        return redirect(url_for("admin_dashboard"))

    @app.get("/admin/dashboard")
    def admin_dashboard() -> Any:
        """Serve the dashboard page.

        Returns:
            The rendered page.
        """
        return _page("dashboard")

    @app.get("/admin/sessions")
    def admin_sessions() -> Any:
        """Serve the sessions page.

        Returns:
            The rendered page.
        """
        return _page("sessions")

    @app.get("/admin/events")
    def admin_events() -> Any:
        """Serve the events page.

        Returns:
            The rendered page.
        """
        return _page("events")

    @app.get("/admin/techniques")
    def admin_techniques() -> Any:
        """Serve the techniques page.

        Returns:
            The rendered page.
        """
        return _page("techniques")

    @app.get("/admin/config")
    def admin_config() -> Any:
        """Serve the configuration page.

        Returns:
            The rendered page.
        """
        return _page("config")

    @app.get("/admin/reports")
    def admin_reports() -> Any:
        """Serve the reports page.

        Returns:
            The rendered page.
        """
        return _page("reports")

    @app.get("/admin/database")
    def admin_database() -> Any:
        """Serve the database page.

        Returns:
            The rendered page.
        """
        return _page("database")

    return app
