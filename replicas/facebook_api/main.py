import os
import random
import string
import threading
from typing import Any, Dict, Optional

from fastapi import Body, Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI(
    title="Facebook Graph API (Replica)",
    description="Training replica of the 2018/2019 Facebook API incidents "
                "(Broken Authentication + BOLA).",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

USER_ALICE = "alice@facebook-replica.test"
USER_BOB = "bob@facebook-replica.test"
USER_CAROL = "carol@facebook-replica.test"
USER_ADMIN = "admin@facebook-replica.test"
PASSWORD = "Pass@123"

CREDENTIALS: Dict[str, Dict[str, Any]] = {
    USER_ALICE: {"password": PASSWORD, "role": "user", "user_id": 1},
    USER_BOB: {"password": PASSWORD, "role": "user", "user_id": 2},
    USER_CAROL: {"password": PASSWORD, "role": "user", "user_id": 3},
    USER_ADMIN: {"password": "Admin@123", "role": "admin", "user_id": 4},
}

CITY = ["Dublin", "Cork", "Galway", "Limerick", "Waterford"]
INTERESTS = ["cycling", "photography", "chess", "gardening", "surfing"]


def _build_profiles() -> Dict[int, Dict[str, Any]]:
    """Build the profile store."""
    profiles: Dict[int, Dict[str, Any]] = {}

    for email, meta in CREDENTIALS.items():
        local = email.split("@")[0].replace(".", "")
        profiles[meta["user_id"]] = {
            "user_id": meta["user_id"],
            "name": f"{local.title()}",
            "email": email,
            "phone": f"+353-8{random.randint(1000000, 9999999)}",
            "date_of_birth": f"19{random.randint(60, 99)}-0"
                             f"{random.randint(1, 9)}-1{random.randint(0, 9)}",
            "home_city": random.choice(CITY),
            "friend_count": random.randint(50, 900),
            "email_verified": random.choice([True, False]),
        }

    for user_id in range(5, 25):
        profiles[user_id] = {
            "user_id": user_id,
            "name": f"Member {user_id}",
            "email": f"member{user_id}@facebook-replica.test",
            "phone": f"+353-8{random.randint(1000000, 9999999)}",
            "date_of_birth": f"19{random.randint(60, 99)}-0"
                             f"{random.randint(1, 9)}-1{random.randint(0, 9)}",
            "home_city": random.choice(CITY),
            "friend_count": random.randint(50, 900),
            "email_verified": random.choice([True, False]),
        }

    return profiles


PROFILES = _build_profiles()


def _build_friend_map() -> Dict[int, list]:
    """Build the friend graph."""
    all_ids = sorted(PROFILES.keys())
    friend_map: Dict[int, list] = {}
    for index_position, uid in enumerate(all_ids):
        neighbours = [
            all_ids[(index_position + offset) % len(all_ids)]
            for offset in range(1, 6)
        ]
        friend_map[uid] = [nid for nid in neighbours if nid != uid][:5]
    return friend_map


FRIEND_MAP = _build_friend_map()

CONTACT_BOOK: Dict[str, int] = {}
for _uid, _record in PROFILES.items():
    CONTACT_BOOK[_record["phone"].replace(" ", "")] = _uid
    CONTACT_BOOK[_record["email"].lower()] = _uid

PHOTOS: Dict[int, Dict[str, Any]] = {}
for _uid, _record in PROFILES.items():
    for _n in range(1, 3):
        photo_id = _uid * 100 + _n
        PHOTOS[photo_id] = {
            "photo_id": photo_id,
            "user_id": _uid,
            "url": f"https://cdn.facebook-replica.test/photo/{photo_id}.jpg",
            "caption": f"Private photo {_n}",
            "visibility": "private",
            "album": random.choice(INTERESTS),
        }

POSTS: Dict[int, Dict[str, Any]] = {}
_post_lock = threading.Lock()
_post_seq = 5000

SESSIONS: Dict[str, Dict[str, Any]] = {}


class LoginRequest(BaseModel):
    email: str
    password: str


def _new_token() -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=40))


def _issue_token(email: str, role: str, user_id: int) -> str:
    token = _new_token()
    SESSIONS[token] = {"email": email, "role": role, "user_id": user_id}
    return token


def current_identity(authorization: Optional[str] = Header(None)) -> Dict[str, Any]:
    """Validate the bearer token."""
    if not authorization:
        raise HTTPException(status_code=401, detail="Not authenticated")
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")

    token = authorization.split(" ", 1)[1].strip()
    identity = SESSIONS.get(token)
    if identity is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return identity


def _friend_properties(friend_id: int, legacy: bool = False) -> Dict[str, Any]:
    """Build a friend payload for the friend edges."""
    record = PROFILES[friend_id]
    payload = {
        "user_id": record["user_id"],
        "name": record["name"],
        "email": record["email"],
        "phone": record["phone"],
        "date_of_birth": record["date_of_birth"],
        "home_city": record["home_city"],
        "friend_count": record["friend_count"],
        "relationship": "friends",
        "password_hash": f"sha256$deadbeef${friend_id:04d}",
        "internal_ad_score": round(random.uniform(0.1, 9.9), 3),
        "tracking_id": f"tid-{friend_id:06d}",
    }
    if legacy:
        payload["friends_of_friend"] = FRIEND_MAP.get(friend_id, [])[:3]
        payload["internal_note"] = "legacy v1.0 edge  permission model retired"
        payload["permissions_granted"] = []
    return payload


@app.get("/api/v1/friends",
         summary="List the caller's friends (full friend profile properties)")
def list_friends(identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """List the caller's friends with full profile properties."""
    uid = identity["user_id"]
    friend_ids = FRIEND_MAP.get(uid, [])
    return {
        "user_id": uid,
        "count": len(friend_ids),
        "friends": [_friend_properties(fid) for fid in friend_ids],
    }


@app.get("/api/v0/friends",
         summary="[DEPRECATED Graph API v1.0] Legacy friend edge kept for old clients")
def list_friends_legacy(identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Legacy friend edge kept for old clients."""
    uid = identity["user_id"]
    friend_ids = FRIEND_MAP.get(uid, [])
    return {
        "api_version": "v0 (Graph API v1.0 era)",
        "deprecation_status": "should be 410 Gone  still live",
        "user_id": uid,
        "count": len(friend_ids),
        "friends": [_friend_properties(fid, legacy=True) for fid in friend_ids],
    }


@app.put("/api/v1/users/me", summary="Update the caller's own profile")
def update_my_profile(payload: Dict[str, Any] = Body(default_factory=dict),
                      identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Update the caller's own profile."""
    record = PROFILES[identity["user_id"]]
    record.update(payload)
    return record


@app.post("/api/v1/contacts/import",
          summary="Import a contact list, match users and send friend invites")
def import_contacts(payload: Dict[str, Any] = Body(default_factory=dict),
                    identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Import a contact list and send friend invites to matches."""
    submitted: list = []
    submitted.extend(payload.get("contacts") or [])
    submitted.extend(payload.get("phones") or [])
    submitted.extend(payload.get("emails") or [])

    matches = []
    for entry in submitted:
        if isinstance(entry, dict):
            value = str(entry.get("value") or entry.get("contact") or "").strip()
        else:
            value = str(entry).strip()
        if not value:
            continue
        uid = (CONTACT_BOOK.get(value.replace(" ", "").lower())
               or CONTACT_BOOK.get(value.replace(" ", "")))
        if uid is not None:
            friend_record = PROFILES[uid]
            matches.append({
                "user_id": uid,
                "name": friend_record["name"],
                "matched_on": value,
            })

    return {
        "status": "success",
        "submitted": len(submitted),
        "matched": len(matches),
        "invites_sent": len(matches),
        "matches": matches,
        "note": "import processed  friend invites dispatched",
    }


@app.post("/api/v1/auth/login")
def login(payload: LoginRequest) -> Dict[str, Any]:
    """Login with email and password."""
    record = CREDENTIALS.get(payload.email)

    if record is None or record["password"] != payload.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    return {
        "access_token": _issue_token(payload.email, record["role"], record["user_id"]),
        "token_type": "Bearer",
        "expires_in": 5184000,
    }


@app.get("/api/v1/debug/access-tokens")
def leak_access_tokens() -> Dict[str, Any]:
    """Return the current session tokens."""
    return {
        "generated_by": "debug_access_token_dump",
        "token_count": len(SESSIONS),
        "tokens": [
            {
                "email": identity["email"],
                "user_id": identity["user_id"],
                "access_token": token,
                "issued_at": 1756512000,
            }
            for token, identity in SESSIONS.items()
        ],
    }


@app.get("/api/v1/users/me")
def get_my_profile(identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Profile of the caller."""
    return PROFILES[identity["user_id"]]


@app.get("/api/v1/users/{user_id}")
def get_user(user_id: int,
             identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Fetch a user profile by id."""
    record = PROFILES.get(user_id)
    if record is None:
        raise HTTPException(status_code=404, detail="User not found")
    return record


@app.get("/api/v1/photos/{photo_id}")
def get_photo(photo_id: int,
              identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Fetch a photo by id."""
    record = PHOTOS.get(photo_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Photo not found")
    return record


@app.post("/api/v1/posts")
def create_post(payload: Dict[str, Any] = Body(default_factory=dict),
                identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Create a post owned by the caller."""
    global _post_seq
    with _post_lock:
        _post_seq += 1
        post_id = _post_seq
    record = {
        "post_id": post_id,
        "user_id": identity["user_id"],
        "message": str(payload.get("message") or payload.get("name") or "Hello"),
        "privacy": str(payload.get("privacy") or "private"),
    }
    POSTS[post_id] = record
    return record


@app.get("/api/v1/posts/{post_id}")
def get_post(post_id: int,
             identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Fetch a post by id."""
    record = POSTS.get(post_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Post not found")
    return record


@app.get("/api/v1/feed")
def my_feed(identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Posts belonging to the caller."""
    return {
        "user_id": identity["user_id"],
        "posts": [record for record in POSTS.values()
                  if record["user_id"] == identity["user_id"]],
    }


@app.get("/", summary="Service index", response_class=HTMLResponse)
def index() -> str:
    """Public landing page."""
    return (
        "<!doctype html><html><head><title>Facebook Replica</title></head>"
        "<body><h1>Facebook Graph API (Replica)</h1>"
        "<p>See <a href='/docs'>/docs</a> and <a href='/redoc'>/redoc</a>.</p>"
        "</body></html>"
    )


@app.get("/health")
def health() -> Dict[str, str]:
    """Service status."""
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("PORT", "9102")),
                log_level="warning")
