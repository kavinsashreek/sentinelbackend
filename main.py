from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import sqlite3
import re

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], 
    allow_credentials=False, 
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_NAME = "sentinel.db"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL,
            city TEXT,
            UNIQUE(email, role)
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS hazards (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            latitude REAL,
            longitude REAL,
            hazard_type TEXT,
            severity INTEGER,
            city TEXT,
            status TEXT DEFAULT 'active'
        )
    ''')
    conn.commit()
    conn.close()

init_db()

class UserAuth(BaseModel):
    email: str
    password: str
    role: str
    username: str = "Citizen"

class HazardReport(BaseModel):
    latitude: float
    longitude: float
    hazard_type: str
    severity: int
    city: str

class HazardResolve(BaseModel):
    hazard_id: int
    evidence_photo_base64: str

@app.post("/register")
async def register(user: UserAuth):
    clean_email = user.email.strip().lower()
    
    if not clean_email or not re.match(r"[^@]+@[^@]+\.[^@]+", clean_email):
        raise HTTPException(status_code=400, detail="A valid email address is strictly required.")
        
    if len(user.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters long.")
    if not any(char.isdigit() for char in user.password):
        raise HTTPException(status_code=400, detail="Password must contain at least one numerical digit.")
    if not any(char.isupper() for char in user.password):
        raise HTTPException(status_code=400, detail="Password must contain at least one uppercase letter.")
    
    try:
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        display_name = clean_email.split('@')[0] if user.username == "Citizen" else user.username
        c.execute("INSERT INTO users (email, username, password, role, city) VALUES (?, ?, ?, ?, ?)",
                  (clean_email, display_name, user.password, user.role, "Salem"))
        conn.commit()
        conn.close()
        return {"status": "success", "message": "Account created. You can now log in."}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="This email is already registered under this specific role.")

@app.post("/login")
async def login(user: UserAuth):
    clean_email = user.email.strip().lower()
    if not clean_email or not user.password:
        raise HTTPException(status_code=400, detail="Email and password fields cannot be left blank.")

    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("SELECT username, email, role, city FROM users WHERE email=? AND password=? AND role=?", 
              (clean_email, user.password, user.role))
    res = c.fetchone()
    conn.close()
    
    if res:
        return {"username": res[0], "email": res[1], "role": res[2], "city": res[3] or "Salem"}
    raise HTTPException(status_code=401, detail="Authentication failed. Invalid email, password, or role.")

@app.post("/report-hazard")
async def report_hazard(report: HazardReport):
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("INSERT INTO hazards (latitude, longitude, hazard_type, severity, city) VALUES (?, ?, ?, ?, ?)",
              (report.latitude, report.longitude, report.hazard_type, report.severity, report.city))
    conn.commit()
    conn.close()
    return {"status": "success", "message": "Hazard added to network."}

@app.get("/get-hazards")
async def get_hazards():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM hazards WHERE status='active'")
    rows = c.fetchall()
    conn.close()
    return {"data": [dict(ix) for ix in rows]}

@app.post("/resolve-hazard")
async def resolve_hazard(req: HazardResolve):
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("UPDATE hazards SET status='resolved' WHERE id=?", (req.hazard_id,))
    conn.commit()
    conn.close()
    return {"status": "success", "message": "Hazard removed from map."}