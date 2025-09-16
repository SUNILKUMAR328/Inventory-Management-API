from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr
from pymongo import MongoClient
from bson import ObjectId
from datetime import datetime, timedelta
import bcrypt
import jwt

# ==============================
# CONFIG
# ==============================
SECRET_KEY = "MY_SECRET_KEY"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

app = FastAPI(title="Inventory Management API", version="2.0")

# MongoDB connection
client = MongoClient("mongodb://localhost:27017/")
db = client["inventory_db"]

users_col = db["users"]
products_col = db["products"]
categories_col = db["categories"]
transactions_col = db["transactions"]
token_blacklist_col = db["token_blacklist"]

security = HTTPBearer()

# ==============================
# HELPERS
# ==============================
def create_access_token(data: dict, expires_delta: timedelta = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    if token_blacklist_col.find_one({"token": token}):
        raise HTTPException(status_code=401, detail="Token blacklisted")

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email = payload.get("sub")
        if email is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        user = users_col.find_one({"email": email})
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

# ==============================
# MODELS
# ==============================
class UserSignup(BaseModel):
    email: EmailStr
    password: str
    name: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class Category(BaseModel):
    name: str
    description: str | None = None

class Product(BaseModel):
    name: str
    description: str
    category_id: str
    sku: str
    price: float
    cost: float
    quantity: int
    min_stock_level: int
    max_stock_level: int

class Transaction(BaseModel):
    product_id: str
    type: str  # "purchase" or "sale"
    quantity: int
    price: float | None = None  # sale price
    cost: float | None = None   # purchase cost

# ==============================
# AUTH ROUTES
# ==============================
@app.post("/signup")
def signup(user: UserSignup):
    if users_col.find_one({"email": user.email}):
        raise HTTPException(status_code=400, detail="Email already registered")

    hashed_pw = bcrypt.hashpw(user.password.encode("utf-8"), bcrypt.gensalt())
    users_col.insert_one({"email": user.email, "password": hashed_pw, "name": user.name})
    return {"message": "User created successfully"}

@app.post("/login")
def login(user: UserLogin):
    db_user = users_col.find_one({"email": user.email})
    if not db_user or not bcrypt.checkpw(user.password.encode("utf-8"), db_user["password"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    token = create_access_token({"sub": user.email, "name": db_user["name"]})
    return {"access_token": token, "token_type": "bearer"}

# ==============================
# CATEGORY ROUTES
# ==============================
@app.post("/categories")
def create_category(category: Category, user=Depends(get_current_user)):
    result = categories_col.insert_one(category.dict())
    return {"message": "Category created", "category_id": str(result.inserted_id)}

@app.get("/categories")
def list_categories(user=Depends(get_current_user)):
    cats = []
    for c in categories_col.find():
        cats.append({"id": str(c["_id"]), "name": c["name"], "description": c.get("description")})
    return cats

# ==============================
# PRODUCT ROUTES
# ==============================
@app.post("/products")
def create_product(product: Product, user=Depends(get_current_user)):
    # check category exists
    if not categories_col.find_one({"_id": ObjectId(product.category_id)}):
        raise HTTPException(status_code=404, detail="Category not found")

    result = products_col.insert_one(product.dict())
    return {"message": "Product created", "product_id": str(result.inserted_id)}

@app.get("/products")
def list_products(user=Depends(get_current_user)):
    items = []
    for p in products_col.find():
        items.append({
            "id": str(p["_id"]),
            "name": p["name"],
            "sku": p["sku"],
            "quantity": p["quantity"],
            "price": p["price"]
        })
    return items

# ==============================
# TRANSACTION ROUTES
# ==============================
@app.post("/transactions")
def create_transaction(tx: Transaction, user=Depends(get_current_user)):
    product = products_col.find_one({"_id": ObjectId(tx.product_id)})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")

    # update stock depending on type
    if tx.type == "purchase":
        new_qty = product["quantity"] + tx.quantity
        products_col.update_one({"_id": product["_id"]}, {"$set": {"quantity": new_qty}})
        tx_record = {
            "product_id": str(product["_id"]),
            "type": "purchase",
            "quantity": tx.quantity,
            "cost": tx.cost,
            "date": datetime.utcnow(),
            "user": user["email"]
        }

    elif tx.type == "sale":
        if product["quantity"] < tx.quantity:
            raise HTTPException(status_code=400, detail="Not enough stock")
        new_qty = product["quantity"] - tx.quantity
        products_col.update_one({"_id": product["_id"]}, {"$set": {"quantity": new_qty}})
        tx_record = {
            "product_id": str(product["_id"]),
            "type": "sale",
            "quantity": tx.quantity,
            "price": tx.price,
            "date": datetime.utcnow(),
            "user": user["email"]
        }

    else:
        raise HTTPException(status_code=400, detail="Invalid transaction type")

    result = transactions_col.insert_one(tx_record)
    return {"message": "Transaction recorded", "transaction_id": str(result.inserted_id)}

@app.get("/transactions")
def list_transactions(user=Depends(get_current_user)):
    txs = []
    for t in transactions_col.find():
        txs.append({
            "id": str(t["_id"]),
            "product_id": t["product_id"],
            "type": t["type"],
            "quantity": t["quantity"],
            "date": t["date"],
            "user": t["user"]
        })
    return txs
