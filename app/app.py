"""Portail employes : application de demonstration du pipeline DevSecOps.

Mesures de securite integrees :
- mots de passe haches, comparaisons a temps constant
- jeton CSRF sur chaque formulaire
- blocage d'une adresse IP apres trop d'echecs de connexion
- en-tetes de securite (CSP, anti-clickjacking...)
- echappement automatique des sorties (protection XSS)
- journaux JSON au format ECS, prets pour Elasticsearch
"""
import hmac
import json
import logging
import os
import secrets
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

from flask import Flask, abort, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; object-src 'none'; base-uri 'self'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}

DOCUMENTS = [
    "Planning des equipes - decembre",
    "Procedure de demande de conges",
    "Charte informatique de l'entreprise",
    "Guide de connexion au VPN",
    "Note de service : sensibilisation au phishing",
]


class EcsJsonFormatter(logging.Formatter):
    """Ecrit chaque evenement sur une ligne JSON au format Elastic Common Schema."""

    def format(self, record):
        doc = {
            "@timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "log": {"level": record.levelname.lower()},
            "message": record.getMessage(),
            "service": {"name": "portail-employes"},
        }
        doc.update(getattr(record, "ecs", {}))
        return json.dumps(doc, ensure_ascii=False)


class LoginGuard:
    """Compte les echecs de connexion par adresse IP sur une fenetre glissante."""

    def __init__(self, max_failures, window_seconds):
        self.max_failures = max_failures
        self.window = window_seconds
        self._failures = defaultdict(deque)
        self._lock = threading.Lock()

    def _purge(self, ip, now):
        attempts = self._failures[ip]
        while attempts and now - attempts[0] > self.window:
            attempts.popleft()
        return attempts

    def is_blocked(self, ip):
        with self._lock:
            return len(self._purge(ip, time.monotonic())) >= self.max_failures

    def record_failure(self, ip):
        with self._lock:
            now = time.monotonic()
            attempts = self._purge(ip, now)
            attempts.append(now)
            return len(attempts)

    def reset(self, ip):
        with self._lock:
            self._failures.pop(ip, None)


def build_logger(log_file):
    logger = logging.getLogger("portail")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    formatter = EcsJsonFormatter()
    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(formatter)
    logger.addHandler(stream)
    if log_file:
        os.makedirs(os.path.dirname(log_file) or ".", exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    return logger


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # A passer a true derriere un reverse proxy HTTPS
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true",
        PORTAL_USER=os.environ.get("PORTAL_USER", "admin"),
        PORTAL_PASSWORD_HASH=None,
        MAX_FAILURES=int(os.environ.get("MAX_FAILURES", "5")),
        LOCKOUT_SECONDS=int(os.environ.get("LOCKOUT_SECONDS", "300")),
        LOG_FILE=os.environ.get("LOG_FILE"),
    )
    if overrides:
        app.config.update(overrides)

    logger = build_logger(app.config["LOG_FILE"])

    if not app.config["PORTAL_PASSWORD_HASH"]:
        password = os.environ.get("PORTAL_PASSWORD")
        if not password:
            logger.warning("PORTAL_PASSWORD absent : mot de passe aleatoire, connexion impossible")
            password = secrets.token_urlsafe(24)
        app.config["PORTAL_PASSWORD_HASH"] = generate_password_hash(password)

    guard = LoginGuard(app.config["MAX_FAILURES"], app.config["LOCKOUT_SECONDS"])

    def log_event(message, action, category, outcome, level=logging.INFO, status=None, **extra):
        http = {"request": {"method": request.method}}
        if status is not None:
            http["response"] = {"status_code": status}
        ecs = {
            "event": {"action": action, "category": [category], "outcome": outcome},
            "source": {"ip": request.remote_addr},
            "http": http,
            "url": {"path": request.path, "query": request.query_string.decode("utf-8", "replace")},
            "user_agent": {"original": request.headers.get("User-Agent", "")},
        }
        ecs.update(extra)
        logger.log(level, message, extra={"ecs": ecs})

    def check_csrf():
        sent = request.form.get("csrf_token", "").encode()
        expected = session.get("csrf_token", "").encode()
        if not sent or not hmac.compare_digest(sent, expected):
            log_event("Jeton CSRF invalide", "csrf_invalid", "web", "failure", logging.WARNING)
            abort(400)

    @app.context_processor
    def inject_csrf():
        return {"csrf_token": lambda: session.get("csrf_token", ""), "current_user": session.get("user")}

    @app.before_request
    def before_request():
        g.start = time.monotonic()
        if request.endpoint != "health" and "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)

    @app.after_request
    def after_request(response):
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.endpoint != "health":
            duration_ms = round((time.monotonic() - g.get("start", time.monotonic())) * 1000, 2)
            outcome = "success" if response.status_code < 400 else "failure"
            log_event(
                f"{request.method} {request.path} {response.status_code}",
                "http_request", "web", outcome, status=response.status_code,
                portail={"duration_ms": duration_ms},
            )
        return response

    @app.route("/health")
    def health():
        return jsonify(status="ok")

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template("login.html")

        check_csrf()
        ip = request.remote_addr
        username = request.form.get("username", "")[:64]

        if guard.is_blocked(ip):
            log_event("Connexion refusee : adresse bloquee apres trop d'echecs",
                      "login_blocked", "authentication", "failure", logging.WARNING,
                      user={"name": username})
            return render_template("login.html", error="Trop de tentatives. Reessayez dans quelques minutes."), 429

        user_ok = hmac.compare_digest(username.encode(), app.config["PORTAL_USER"].encode())
        password_ok = check_password_hash(app.config["PORTAL_PASSWORD_HASH"], request.form.get("password", ""))

        if user_ok and password_ok:
            guard.reset(ip)
            session.clear()
            session["user"] = username
            session["csrf_token"] = secrets.token_urlsafe(32)
            log_event("Connexion reussie", "login_success", "authentication", "success",
                      user={"name": username})
            return redirect(url_for("espace"))

        attempts = guard.record_failure(ip)
        log_event("Echec de connexion", "login_failure", "authentication", "failure", logging.WARNING,
                  user={"name": username}, portail={"failed_attempts": attempts})
        return render_template("login.html", error="Identifiants invalides."), 401

    @app.route("/espace")
    def espace():
        if "user" not in session:
            return redirect(url_for("login"))
        return render_template("espace.html", documents=DOCUMENTS)

    @app.route("/logout", methods=["POST"])
    def logout():
        check_csrf()
        session.clear()
        return redirect(url_for("index"))

    @app.route("/recherche")
    def recherche():
        query = request.args.get("q", "")[:200]
        results = [d for d in DOCUMENTS if query and query.lower() in d.lower()]
        # Jinja echappe automatiquement "query" : un <script> injecte s'affiche comme du texte
        return render_template("recherche.html", query=query, results=results)

    return app


app = create_app()
