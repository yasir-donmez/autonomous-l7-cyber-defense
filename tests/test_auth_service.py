from fastapi.testclient import TestClient
from services.auth_service.main import app, hash_password, create_jwt_token, verify_jwt_token

client = TestClient(app)

def test_hash_password_consistency():
    h1 = hash_password("secret123")
    h2 = hash_password("secret123")
    assert h1 == h2
    assert h1 != "secret123"
    assert len(h1) == 64  # SHA-256 hex length

def test_jwt_token_roundtrip():
    token = create_jwt_token("yasir")
    payload = verify_jwt_token(token)
    assert payload["sub"] == "yasir"
    assert "exp" in payload

def test_login_success():
    response = client.post("/login", json={"username": "yasir", "password": "project2026"})
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["username"] == "yasir"
    assert "token" in data

    # Verify the generated token
    token = data["token"]
    verify_resp = client.get(f"/verify?token={token}")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True

def test_login_invalid_credentials():
    response = client.post("/login", json={"username": "yasir", "password": "wrongpassword"})
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid credentials"

def test_verify_invalid_token():
    response = client.get("/verify?token=invalid.token.signature")
    assert response.status_code == 403

def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
