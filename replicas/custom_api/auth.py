import jwt
import datetime
from database import users_db, sessions_db

SECRET_KEY = "secret"
ALGORITHM = "HS256"


def create_token(user_id: int, role: str) -> str:
    """Create a JWT for a user."""
    payload = {
        "user_id": user_id,
        "role": role,
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    sessions_db[token] = {"user_id": user_id, "role": role}
    return token


def decode_token(token: str) -> dict:
    """Decode and verify a JWT."""
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
            options={"verify_exp": False}
        )
        return payload
    except jwt.InvalidTokenError:
        return None


def get_user_from_token(token: str) -> dict:
    payload = decode_token(token)
    if not payload:
        return None
    user_id = payload.get("user_id")
    return users_db.get(user_id)
