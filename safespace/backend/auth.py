import hashlib, hmac, os, time
import jwt
from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlalchemy.orm import Session
from database import SessionLocal, User

# Set a real secret before deploying:  export SAFESPACE_SECRET="long-random-string"
SECRET = os.environ.get("SAFESPACE_SECRET", "dev-only-secret-change-me-before-deploying-0123456789")
router = APIRouter(prefix="/api/auth", tags=["auth"])
bearer = HTTPBearer(auto_error=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_pw(pw: str, salt_hex: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt_hex), 200_000).hex()


def make_token(uid: int) -> str:
    return jwt.encode({"sub": str(uid), "exp": int(time.time()) + 7 * 86400}, SECRET, algorithm="HS256")


class Creds(BaseModel):
    name: str = ""
    email: str
    password: str


def reply(u: User):
    return {"token": make_token(u.id), "user": {"id": u.id, "name": u.name, "email": u.email}}


@router.post("/register")
def register(c: Creds, db: Session = Depends(get_db)):
    email = c.email.strip().lower()
    if "@" not in email or len(c.password) < 8 or not c.name.strip():
        raise HTTPException(400, "Enter your name, a valid email, and a password of at least 8 characters.")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(409, "This email already has an account. Try signing in.")
    salt = os.urandom(16).hex()
    u = User(name=c.name.strip(), email=email, salt=salt, password_hash=hash_pw(c.password, salt))
    db.add(u); db.commit(); db.refresh(u)
    return reply(u)


@router.post("/login")
def login(c: Creds, db: Session = Depends(get_db)):
    u = db.query(User).filter(User.email == c.email.strip().lower()).first()
    if not u or not hmac.compare_digest(u.password_hash, hash_pw(c.password, u.salt)):
        raise HTTPException(401, "Email or password is incorrect.")
    return reply(u)


def current_user(cred: HTTPAuthorizationCredentials = Depends(bearer), db: Session = Depends(get_db)) -> User:
    try:
        uid = int(jwt.decode(cred.credentials, SECRET, algorithms=["HS256"])["sub"])
    except Exception:
        raise HTTPException(401, "Please sign in again.")
    u = db.get(User, uid)
    if not u:
        raise HTTPException(401, "Please sign in again.")
    return u
