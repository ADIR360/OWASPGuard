"""
JWT authentication for OWASPGuard.
- Argon2id password hashing
- JWT token generation / verification
- FastAPI dependencies: get_current_user, require_admin
"""
import os
import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from pydantic import BaseModel
from sqlalchemy.orm import Session

from OWASPGuard.api.db import get_db, User, UserRole

log = logging.getLogger(__name__)

SECRET_KEY = os.getenv("JWT_SECRET_KEY", "owaspguard-dev-secret-change-in-prod-2024")
ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "1440"))

ph = PasswordHasher()
security = HTTPBearer(auto_error=False)


# --- Pydantic ---
class SignupRequest(BaseModel):
    username: str
    email: str
    password: str

class LoginRequest(BaseModel):
    email: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user_id: int
    username: str
    role: str


# --- Password ---
def hash_password(pw: str) -> str:
    return ph.hash(pw)

def verify_password(plain: str, hashed: str) -> bool:
    try:
        return ph.verify(hashed, plain)
    except VerifyMismatchError:
        return False


# --- JWT ---
def create_token(data: dict) -> str:
    to_encode = data.copy()
    to_encode["exp"] = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


# --- FastAPI deps ---
def get_current_user(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db),
) -> User:
    if creds is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    payload = decode_token(creds.credentials)
    uid = payload.get("sub")
    if uid is None:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = db.query(User).filter(User.id == int(uid)).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user

def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != UserRole.ADMIN:
        raise HTTPException(status_code=403, detail="Admin access required")
    return user

def require_developer_or_admin(user: User = Depends(get_current_user)) -> User:
    if user.role == UserRole.VIEWER:
        raise HTTPException(status_code=403, detail="Developer or admin access required")
    return user


# --- Handlers ---
def do_signup(req: SignupRequest, db: Session) -> TokenResponse:
    exists = db.query(User).filter(
        (User.email == req.email) | (User.username == req.username)
    ).first()
    if exists:
        raise HTTPException(status_code=400, detail="Username or email already exists")
    # All signups default to VIEWER — only admin can promote
    user = User(
        username=req.username, email=req.email,
        password_hash=hash_password(req.password), role=UserRole.VIEWER,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    token = create_token({"sub": str(user.id), "role": user.role.value})
    return TokenResponse(
        access_token=token, user_id=user.id,
        username=user.username, role=user.role.value,
    )

def do_login(req: LoginRequest, db: Session) -> TokenResponse:
    user = db.query(User).filter(User.email == req.email).first()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    token = create_token({"sub": str(user.id), "role": user.role.value})
    return TokenResponse(
        access_token=token, user_id=user.id,
        username=user.username, role=user.role.value,
    )
