import os
import random
import string
import threading
import time
from typing import Any, Dict, Optional

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(
    title="T-Mobile Customer API (Replica)",
    description="Training replica of the 2023 T-Mobile API incident (BOLA only).",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

USER_ALICE = "alice@tmobile-replica.test"
USER_BOB = "bob@tmobile-replica.test"
USER_ADMIN = "admin@tmobile-replica.test"
PASSWORD = "Pass@123"

CUSTOMERS_BY_EMAIL: Dict[str, Dict[str, Any]] = {
    USER_ALICE: {"password": PASSWORD, "role": "user", "customer_id": 1},
    USER_BOB: {"password": PASSWORD, "role": "user", "customer_id": 2},
    USER_ADMIN: {"password": "Admin@123", "role": "admin", "customer_id": 3},
}

CITY = ["Denver", "Austin", "Portland", "Tampa", "Reno", "Boise", "Toledo"]
STREET = ["Larkspur", "Cedar", "Juniper", "Alder", "Sable", "Cypress", "Mesa"]


def _build_customers() -> Dict[int, Dict[str, Any]]:
    """Build the customer records."""
    customers: Dict[int, Dict[str, Any]] = {}

    for email, meta in CUSTOMERS_BY_EMAIL.items():
        customer_id = meta["customer_id"]
        local = email.split("@")[0].replace(".", "")
        customers[customer_id] = {
            "customer_id": customer_id,
            "full_name": f"{local.title()}",
            "email": email,
            "phone": f"+1-555-{random.randint(1000, 9999)}",
            "date_of_birth": f"19{random.randint(60, 99)}-0"
                             f"{random.randint(1, 9)}-1{random.randint(0, 9)}",
            "street_address": f"{random.randint(12, 980)} {random.choice(STREET)} St, "
                              f"{random.choice(CITY)}",
            "account_number": f"T{100000000 + customer_id * 7919}",
            "line_status": "Active",
        }

    for customer_id in range(4, 25):
        customers[customer_id] = {
            "customer_id": customer_id,
            "full_name": f"Customer {customer_id}",
            "email": f"customer{customer_id}@tmobile-replica.test",
            "phone": f"+1-555-{random.randint(1000, 9999)}",
            "date_of_birth": f"19{random.randint(60, 99)}-0"
                             f"{random.randint(1, 9)}-1{random.randint(0, 9)}",
            "street_address": f"{random.randint(12, 980)} {random.choice(STREET)} St, "
                              f"{random.choice(CITY)}",
            "account_number": f"T{100000000 + customer_id * 7919}",
            "line_status": "Active",
        }

    return customers


CUSTOMERS = _build_customers()

ACCOUNTS: Dict[int, Dict[str, Any]] = {}
for _cid, _record in CUSTOMERS.items():
    ACCOUNTS[_cid] = {
        "account_id": _cid,
        "customer_id": _cid,
        "account_number": _record["account_number"],
        "plan": random.choice(["Essential", "Plus", "Max", "Espresso"]),
        "monthly_charge": random.choice([55.0, 70.0, 85.0, 95.0]),
        "balance_due": round(random.uniform(0, 240), 2),
        "autopay": random.choice([True, False]),
    }

TICKETS: Dict[int, Dict[str, Any]] = {}
_ticket_lock = threading.Lock()
_ticket_seq = 1000

SESSIONS: Dict[str, Dict[str, Any]] = {}


class LoginRequest(BaseModel):
    email: str
    password: str


def _new_token() -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=40))


def _issue_token(email: str, role: str, customer_id: int) -> str:
    token = _new_token()
    SESSIONS[token] = {"email": email, "role": role, "customer_id": customer_id}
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


LOGIN_FAILURES: Dict[str, list] = {}
LOGIN_LOCK = threading.Lock()
MAX_LOGIN_FAILURES = 5
RATE_LIMIT_WINDOW_SECONDS = 60


def _recent_failures(client_key: str) -> list:
    """Recent failed logins for this caller."""
    now = time.time()
    with LOGIN_LOCK:
        attempts = [t for t in LOGIN_FAILURES.get(client_key, []) if now - t < RATE_LIMIT_WINDOW_SECONDS]
        if attempts:
            LOGIN_FAILURES[client_key] = attempts
        else:
            LOGIN_FAILURES.pop(client_key, None)
    return attempts


def _record_failure(client_key: str) -> None:
    with LOGIN_LOCK:
        LOGIN_FAILURES.setdefault(client_key, []).append(time.time())


def _clear_failures(client_key: str) -> None:
    with LOGIN_LOCK:
        LOGIN_FAILURES.pop(client_key, None)


@app.post("/api/v1/auth/login")
def login(payload: LoginRequest, request: Request) -> Dict[str, Any]:
    """Login with email and password. Rate limited per caller."""
    client_key = request.client.host if request.client else "unknown"

    if len(_recent_failures(client_key)) >= MAX_LOGIN_FAILURES:
        raise HTTPException(status_code=429, detail="Too many failed attempts")

    record = CUSTOMERS_BY_EMAIL.get(payload.email)

    if record is None or record["password"] != payload.password:
        _record_failure(client_key)
        raise HTTPException(status_code=401, detail="Invalid credentials")

    _clear_failures(client_key)

    return {
        "access_token": _issue_token(payload.email, record["role"], record["customer_id"]),
        "token_type": "Bearer",
        "expires_in": 3600,
    }


@app.get("/api/v1/customers/me")
def get_my_profile(identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Profile of the caller."""
    return CUSTOMERS[identity["customer_id"]]


@app.get("/api/v1/customers/{customer_id}")
def get_customer(customer_id: int,
                 identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Fetch a customer record by id."""
    record = CUSTOMERS.get(customer_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Customer not found")
    return record


@app.get("/api/v1/accounts/me")
def get_my_account(identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Account of the caller."""
    return ACCOUNTS[identity["customer_id"]]


@app.get("/api/v1/accounts/{account_id}")
def get_account(account_id: int,
                identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Fetch an account by id."""
    record = ACCOUNTS.get(account_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Account not found")
    return record


@app.post("/api/v1/tickets")
def create_ticket(payload: Dict[str, Any] = Body(default_factory=dict),
                  identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Create a support ticket for the caller."""
    global _ticket_seq
    with _ticket_lock:
        _ticket_seq += 1
        ticket_id = _ticket_seq
    record = {
        "ticket_id": ticket_id,
        "customer_id": identity["customer_id"],
        "subject": str(payload.get("subject") or payload.get("name") or "Support request"),
        "body": str(payload.get("content") or payload.get("body") or ""),
        "status": "OPEN",
    }
    TICKETS[ticket_id] = record
    return record


@app.get("/api/v1/tickets/{ticket_id}")
def get_ticket(ticket_id: int,
               identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Fetch a support ticket by id."""
    record = TICKETS.get(ticket_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Ticket not found")
    return record


@app.get("/api/v1/plans")
def list_plans(identity: Dict[str, Any] = Depends(current_identity)) -> Dict[str, Any]:
    """Available plans."""
    return {
        "plans": [
            {"code": "ESSENTIAL", "monthly_charge": 55.0},
            {"code": "PLUS", "monthly_charge": 70.0},
            {"code": "MAX", "monthly_charge": 85.0},
        ]
    }


@app.get("/health")
def health() -> Dict[str, str]:
    """Service status."""
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("PORT", "9101")),
                log_level="warning")
