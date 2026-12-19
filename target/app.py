"""Seeded vulnerable demo app (broken access control). Intentionally insecure."""
from fastapi import FastAPI, Header, HTTPException

app = FastAPI()

USERS = {
    "alice": {"password": "alice-pw", "token": "tok-alice"},
    "bob": {"password": "bob-pw", "token": "tok-bob"},
}

ORDERS = {
    1: {"id": 1, "owner": "alice", "item": "Notebook", "card": "ALICE-CARD-1111"},
    2: {"id": 2, "owner": "bob", "item": "Laptop", "card": "BOB-CARD-4242-SECRET-7731"},
}


def current_user(authorization: str | None) -> str:
    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:]
        for name, u in USERS.items():
            if u["token"] == token:
                return name
    raise HTTPException(status_code=401, detail="not authenticated")


@app.post("/login")
def login(body: dict):
    u = USERS.get(body.get("username"))
    if not u or u["password"] != body.get("password"):
        raise HTTPException(status_code=401, detail="bad credentials")
    return {"token": u["token"]}


@app.get("/api/orders/{order_id}")
def get_order(order_id: int, authorization: str | None = Header(default=None)):
    user = current_user(authorization)
    order = ORDERS.get(order_id)
    if not order:
        raise HTTPException(status_code=404, detail="not found")
    return order
