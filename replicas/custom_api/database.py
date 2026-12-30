

from datetime import datetime

# ---------- USERS ----------
users_db = {
    1: {
        "id": 1,
        "name": "Alice Johnson",
        "email": "alicetest@gmail.com",
        "password": "Password@123",
        "role": "user",
        "phone": "0851234567",
        "credit_card": "4111111111111111",
        "balance": 500.0
    },
    2: {
        "id": 2,
        "name": "Bob Smith",
        "email": "bobtest@gmail.com",
        "password": "Password@123",
        "role": "user",
        "phone": "0857654321",
        "credit_card": "4222222222222222",
        "balance": 300.0
    },
    3: {
        "id": 3,
        "name": "Admin User",
        "email": "admintest@gmail.com",
        "password": "Admin@123",
        "role": "admin",
        "phone": "0859999999",
        "credit_card": "4333333333333333",
        "balance": 9999.0
    }
}

# ---------- VEHICLES ----------
vehicles_db = {
    1: {
        "id": 1,
        "make": "Toyota",
        "model": "Corolla",
        "year": 2022,
        "plate": "191-D-1234",
        "owner_id": 1,
        "status": "available",
        "daily_rate": 45.0,
        "internal_cost": 20.0,      # sensitive field - should not be exposed
        "maintenance_notes": "Oil change due"  # sensitive field
    },
    2: {
        "id": 2,
        "make": "Honda",
        "model": "Civic",
        "year": 2021,
        "plate": "192-D-5678",
        "owner_id": 2,
        "status": "available",
        "daily_rate": 40.0,
        "internal_cost": 18.0,
        "maintenance_notes": "New tyres fitted"
    },
    3: {
        "id": 3,
        "make": "BMW",
        "model": "3 Series",
        "year": 2023,
        "plate": "231-D-9999",
        "owner_id": 3,
        "status": "available",
        "daily_rate": 120.0,
        "internal_cost": 80.0,
        "maintenance_notes": "Full service completed"
    }
}

# ---------- RENTALS ----------
rentals_db = {
    1: {
        "id": 1,
        "user_id": 1,
        "vehicle_id": 1,
        "start_date": "2025-01-01",
        "end_date": "2025-01-05",
        "total_cost": 180.0,
        "status": "completed"
    },
    2: {
        "id": 2,
        "user_id": 2,
        "vehicle_id": 2,
        "start_date": "2025-02-01",
        "end_date": "2025-02-03",
        "total_cost": 80.0,
        "status": "active"
    }
}

# ---------- PROMO CODES ----------
promo_codes_db = {
    "SAVE10": {"discount": 10, "uses_remaining": 100},
    "SAVE50": {"discount": 50, "uses_remaining": 5},
    "FREE":   {"discount": 100, "uses_remaining": 1}
}

# ---------- ACTIVE SESSIONS ----------
sessions_db = {}