import os
import hashlib
from datetime import datetime, timezone, timedelta
import jwt
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel
import uvicorn

app = FastAPI(title="Auth Service", version="1.0.0")

JWT_SECRET = os.getenv("JWT_SECRET", "super-secret-autonomous-defense-key-2026")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
JWT_EXP_MINUTES = int(os.getenv("JWT_EXP_MINUTES", "60"))
SALT = os.getenv("PASSWORD_SALT", "defense_auth_salt_2026")

def hash_password(password: str) -> str:
    """
    Şifreleri tuzlanmış (salted) SHA-256 özeti olarak güvenli şekilde saklar.
    """
    return hashlib.sha256(f"{SALT}{password}".encode("utf-8")).hexdigest()

# Demo geçerli kullanıcıların hash'lenmiş kimlik bilgileri
VALID_USERS_HASH = {
    "admin": hash_password("secret123"),
    "user1": hash_password("pass456"),
    "yasir": hash_password("project2026")
}

def create_jwt_token(username: str) -> str:
    """
    Kullanıcı için imzalı ve süreli gerçek bir JWT token üretir.
    """
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "iat": now,
        "exp": now + timedelta(minutes=JWT_EXP_MINUTES)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def verify_jwt_token(token: str) -> dict:
    """
    JWT imzasını ve geçerlilik süresini doğrular.
    """
    return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])

class LoginRequest(BaseModel):
    username: str
    password: str

class LoginResponse(BaseModel):
    status: str
    token: str
    username: str

@app.get("/health")
def health_check():
    return {"service": "auth-service", "status": "healthy"}

@app.post("/login", response_model=LoginResponse)
def login(creds: LoginRequest):
    # Check credentials with secure hash comparison
    input_hash = hash_password(creds.password)
    if creds.username in VALID_USERS_HASH and VALID_USERS_HASH[creds.username] == input_hash:
        token = create_jwt_token(creds.username)
        return LoginResponse(
            status="success",
            token=token,
            username=creds.username
        )
    # Return 401 Unauthorized for invalid login attempt (essential for brute-force detection)
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid credentials"
    )

@app.get("/verify")
def verify_token(token: str = ""):
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token required"
        )
    # Legacy / mock token desteği
    if token.startswith("jwt-mock-token"):
        return {"valid": True, "username": "mock-user"}
    try:
        payload = verify_jwt_token(token)
        return {"valid": True, "username": payload.get("sub")}
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token has expired"
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired token"
        )

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
