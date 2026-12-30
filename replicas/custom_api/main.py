from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from typing import Optional
import httpx
import asyncio
from database import (
    users_db, vehicles_db, rentals_db,
    promo_codes_db, sessions_db)
from auth import create_token, get_user_from_token, decode_token

app = FastAPI(
    title="VehicleRent API",
    description="Vehicle Rental API - Research Testbed",
    version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_current_user(authorization: str = None):
    if not authorization:
        return None
    token = authorization.replace("Bearer ", "")
    return get_user_from_token(token)


@app.post("/auth/login", tags=["Auth"])
def login(credentials: dict):
    """Login with email and password."""
    email = credentials.get("email")
    password = credentials.get("password")

    user = next(
        (u for u in users_db.values() if u["email"] == email),
        None
    )

    if not user:
        raise HTTPException(
            status_code=404,
            detail=f"No account found with email {email}"
        )
    if user["password"] != password:
        raise HTTPException(
            status_code=401,
            detail="Password incorrect for this account"
        )

    token = create_token(user["id"], user["role"])
    return {
        "token": token,
        "user_id": user["id"],
        "role": user["role"],
        "message": "Login successful"
    }


@app.get("/vehicles/{vehicle_id}", tags=["Vehicles"])
def get_vehicle(vehicle_id: int, authorization: Optional[str] = Header(None)):
    """Vehicle details by id."""
    user = get_current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    vehicle = vehicles_db.get(vehicle_id)
    if not vehicle:
        raise HTTPException(status_code=404, detail="Vehicle not found")

    return vehicle


@app.get("/auth/profile", tags=["Auth"])
def get_profile(authorization: Optional[str] = Header(None)):
    """Profile of the token holder."""
    if not authorization:
        raise HTTPException(status_code=401, detail="Token required")

    token = authorization.replace("Bearer ", "")
    payload = decode_token(token)

    if not payload:
        raise HTTPException(status_code=401, detail="Invalid token")

    user = users_db.get(payload.get("user_id"))
    return {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "role": user["role"]
    }


@app.put("/users/{user_id}", tags=["Users"])
def update_user(
    user_id: int,
    update_data: dict,
    authorization: Optional[str] = Header(None)):
    """Update a user record."""
    user = get_current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    target_user = users_db.get(user_id)
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")

    for key, value in update_data.items():
        users_db[user_id][key] = value

    return {"message": "User updated", "user": users_db[user_id]}


@app.get("/rentals", tags=["Rentals"])
def get_all_rentals(
    limit: Optional[int] = None,
    authorization: Optional[str] = Header(None)):
    """List all rentals."""
    user = get_current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    return {"rentals": list(rentals_db.values()), "total": len(rentals_db)}


@app.get("/admin/users", tags=["Admin"])
def get_all_users(authorization: Optional[str] = Header(None)):
    """List all registered users."""
    user = get_current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    return {"users": list(users_db.values())}


@app.post("/rentals/promo", tags=["Rentals"])
def apply_promo(
    promo_data: dict,
    authorization: Optional[str] = Header(None)):
    """Apply a promo code to a rental."""
    user = get_current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    code = promo_data.get("code")
    rental_id = promo_data.get("rental_id")

    promo = promo_codes_db.get(code)
    if not promo:
        raise HTTPException(status_code=404, detail="Promo code not found")

    discount = promo["discount"]
    rental = rentals_db.get(rental_id)

    return {
        "message": "Promo applied",
        "discount_percent": discount,
        "original_cost": rental["total_cost"] if rental else 0,
        "new_cost": rental["total_cost"] * (1 - discount/100) if rental else 0
    }


@app.post("/vehicles/import", tags=["Vehicles"])
async def import_vehicle_data(
    import_data: dict,
    authorization: Optional[str] = Header(None)):
    """Import vehicle data from a supplied URL."""
    user = get_current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    url = import_data.get("url")
    if not url:
        raise HTTPException(status_code=400, detail="URL required")

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(url)
            return {
                "message": "Data imported",
                "status_code": response.status_code,
                "data": response.text[:500]
            }
    except Exception as e:
        return {"message": "Import failed", "error": str(e)}


@app.get("/health", tags=["System"])
def health_check():
    """Service health information."""
    return {
        "status": "healthy",
        "database_url": "postgresql://admin:dbpass123@localhost:5432/vehiclerent",
        "secret_key": "secret",
        "debug_mode": True,
        "admin_email": "admin@test.com",
        "version": "1.0.0",
        "environment": "production"
    }


@app.get("/v1/vehicles", tags=["Vehicles - Deprecated"])
def get_vehicles_v1(authorization: Optional[str] = Header(None)):
    """Older vehicle listing, kept for existing clients."""
    return {
        "vehicles": list(vehicles_db.values()),
        "api_version": "v1",
        "deprecated": True,
        "internal_note": "Migration to v2 pending - do not use in production"
    }


@app.get("/v2/vehicles", tags=["Vehicles"])
def get_vehicles_v2(authorization: Optional[str] = Header(None)):
    """Current vehicle listing."""
    user = get_current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    safe_vehicles = [
        {
            "id": v["id"],
            "make": v["make"],
            "model": v["model"],
            "year": v["year"],
            "status": v["status"],
            "daily_rate": v["daily_rate"]
        }
        for v in vehicles_db.values()
    ]
    return {"vehicles": safe_vehicles, "api_version": "v2"}


@app.post("/payments/process", tags=["Payments"])
async def process_payment(
    payment_data: dict,
    authorization: Optional[str] = Header(None)):
    """Process a payment for a rental."""
    user = get_current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    amount = payment_data.get("amount")
    rental_id = payment_data.get("rental_id")

    mock_external_response = {
        "status": "success",
        "transaction_id": "TXN123456",
        "amount_charged": amount,
        "currency": "EUR",
        "merchant_data": payment_data.get("metadata", {}),
    }

    return {
        "payment_result": mock_external_response,
        "rental_id": rental_id,
        "message": "Payment processed"
    }


@app.get("/", tags=["Root"])
def root():
    """Service banner."""
    return {
        "api": "VehicleRent API",
        "version": "1.0.0",
        "docs": "/docs",
        "warning": "This API is intentionally vulnerable for security research"
    }
