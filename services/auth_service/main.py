from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel
import uvicorn

app = FastAPI(title="Auth Service", version="1.0.0")

# Demo valid user credentials
VALID_USERS = {
    "admin": "secret123",
    "user1": "pass456",
    "yasir": "project2026"
}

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
    # Check credentials
    if creds.username in VALID_USERS and VALID_USERS[creds.username] == creds.password:
        return LoginResponse(
            status="success",
            token=f"jwt-mock-token-for-{creds.username}",
            username=creds.username
        )
    # Return 401 Unauthorized for invalid login attempt (essential for brute-force detection)
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid credentials"
    )

@app.get("/verify")
def verify_token(token: str = ""):
    if token.startswith("jwt-mock-token"):
        return {"valid": True}
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Invalid or expired token"
    )

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
