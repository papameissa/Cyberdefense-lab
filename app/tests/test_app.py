import json

import pytest
from werkzeug.security import generate_password_hash

from app import create_app

PASSWORD = "BonMotDePasse-2026"


@pytest.fixture
def log_file(tmp_path):
    return tmp_path / "app.json"


@pytest.fixture
def client(log_file):
    app = create_app({
        "TESTING": True,
        "PORTAL_USER": "admin",
        "PORTAL_PASSWORD_HASH": generate_password_hash(PASSWORD),
        "LOG_FILE": str(log_file),
        "MAX_FAILURES": 5,
    })
    return app.test_client()


def csrf(client):
    client.get("/login")
    with client.session_transaction() as sess:
        return sess["csrf_token"]


def login(client, password, username="admin"):
    return client.post("/login", data={"csrf_token": csrf(client), "username": username, "password": password})


def events(log_file):
    return [json.loads(line) for line in log_file.read_text().splitlines() if line.strip()]


def test_health(client):
    assert client.get("/health").get_json() == {"status": "ok"}


def test_security_headers(client):
    headers = client.get("/").headers
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"


def test_login_success(client):
    response = login(client, PASSWORD)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/espace")
    assert b"Bonjour admin" in client.get("/espace").data


def test_login_failure(client):
    assert login(client, "mauvais").status_code == 401


def test_csrf_required(client):
    response = client.post("/login", data={"username": "admin", "password": PASSWORD})
    assert response.status_code == 400


def test_lockout_after_too_many_failures(client):
    for _ in range(5):
        assert login(client, "mauvais").status_code == 401
    # Meme le bon mot de passe est refuse pendant le blocage
    assert login(client, PASSWORD).status_code == 429


def test_private_area_requires_login(client):
    response = client.get("/espace")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_search_escapes_html(client):
    body = client.get("/recherche?q=<script>alert(1)</script>").data
    assert b"<script>alert(1)</script>" not in body
    assert b"&lt;script&gt;" in body


def test_logs_are_ecs_json(client, log_file):
    login(client, "mauvais")
    failures = [e for e in events(log_file) if e["event"]["action"] == "login_failure"]
    assert failures, "aucun evenement login_failure"
    event = failures[-1]
    assert event["source"]["ip"] == "127.0.0.1"
    assert event["event"]["category"] == ["authentication"]
    assert event["user"]["name"] == "admin"
