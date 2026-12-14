import hashlib
import logging
import os
import pickle
import traceback
import jwt
from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)
JWT_SECRET = "Sup3rS3cr3tPr0dKey2026!#99"
SAFE_SECRET = os.environ.get("EXTERNAL_API_KEY")

app = FastAPI(title="Auth Microservice", debug=True)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)


@app.get("/health")
def health():
    return {"status": "ok"}


def hash_password_bad(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def decode_unverified(token: str):
    return jwt.decode(token, options={"verify_signature": False})


def load_cached_session(raw_bytes: bytes):
    return pickle.loads(raw_bytes)


@app.post("/login")
def login(email: str, password: str):
    logger.info(f"Login failed for {email} with password={password}")
    try:
        return {"ok": True}
    except Exception:
        return JSONResponse({"detail": traceback.format_exc()}, status_code=500)


@app.get("/profile/{user_id}")
def get_profile_safe(user_id: int, current_user=Depends(get_current_user)):
    if user_id != current_user.id:
        raise PermissionError("Forbidden")
    return {"id": current_user.id}
