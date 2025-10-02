from typing import List, Dict, Optional
from datetime import datetime, timedelta, timezone
import os, time, httpx
from dotenv import load_dotenv
from collections import defaultdict

from fastapi import (
    FastAPI, APIRouter, HTTPException, Request, Depends, status,
    WebSocket, WebSocketDisconnect, Query
)
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, EmailStr
from jose import JWTError, jwt
from jose.utils import base64url_decode
from passlib.context import CryptContext
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

# ------------------------
# Load environment
# ------------------------
load_dotenv()

app = FastAPI(title="Versioned REST + HATEOAS + JWT/Okta + WebSockets")

# ------------------------
# CONFIG
# ------------------------
AUTH_MODE = os.getenv("AUTH_MODE", "local").lower()  # 'local' or 'okta'
OKTA_ISSUER = os.getenv("OKTA_ISSUER")               # e.g. https://dev-xxx.okta.com/oauth2/default or https://dev-xxx.us.auth0.com/
OKTA_AUDIENCE = os.getenv("OKTA_AUDIENCE", "api://default")

# Local JWT config
SECRET_KEY = "change_me_to_a_long_random_secret"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")

# ------------------------
# LOCAL JWT HELPERS
# ------------------------
def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

class Token(BaseModel):
    access_token: str
    token_type: str

# ------------------------
# In-memory accounts (LOCAL mode only)
# ------------------------
class AccountCreate(BaseModel):
    username: str
    email: EmailStr
    password: str

accounts_db: Dict[str, Dict] = {}

def authenticate_user(username: str, password: str):
    user = accounts_db.get(username)
    if not user or not verify_password(password, user["hashed_password"]):
        return None
    return user

# ------------------------
# OKTA / AUTH0 JWT VERIFICATION
# ------------------------
_jwks_cache: Optional[Dict] = None
_jwks_fetched_at: float = 0.0

def _fetch_okta_jwks() -> Dict:
    global _jwks_cache, _jwks_fetched_at
    if _jwks_cache and (time.time() - _jwks_fetched_at < 600):  # cache 10 min
        return _jwks_cache
    if not OKTA_ISSUER:
        raise RuntimeError("OKTA_ISSUER is not set")
    url = OKTA_ISSUER.rstrip("/") + "/.well-known/jwks.json"
    resp = httpx.get(url, timeout=5.0)
    resp.raise_for_status()
    _jwks_cache = resp.json()
    _jwks_fetched_at = time.time()
    return _jwks_cache

def _rsa_key_from_jwk(jwk: Dict):
    n_bytes = base64url_decode(jwk["n"])
    e_bytes = base64url_decode(jwk["e"])
    n_int = int.from_bytes(n_bytes, "big")
    e_int = int.from_bytes(e_bytes, "big")
    public_numbers = rsa.RSAPublicNumbers(e_int, n_int)
    return public_numbers.public_key(default_backend())

def verify_okta_token(token: str) -> Dict:
    if not OKTA_ISSUER:
        raise HTTPException(status_code=500, detail="OKTA_ISSUER not configured")
    unverified = jwt.get_unverified_header(token)
    kid = unverified.get("kid")
    jwks = _fetch_okta_jwks()
    key = None
    for jwk in jwks.get("keys", []):
        if jwk.get("kid") == kid:
            key = _rsa_key_from_jwk(jwk)
            break
    if not key:
        raise HTTPException(status_code=401, detail="Okta/Auth0 public key not found for token 'kid'")

    claims = jwt.decode(
        token,
        key,
        algorithms=["RS256"],
        audience=OKTA_AUDIENCE,
        issuer=OKTA_ISSUER.rstrip("/"),
    )
    return claims

# ------------------------
# AUTH GATE
# ------------------------
async def require_auth(token: str = Depends(oauth2_scheme)):
    if AUTH_MODE == "okta":
        return verify_okta_token(token)
    else:
        credentials_exception = HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials (token invalid/expired)",
            headers={"WWW-Authenticate": "Bearer"},
        )
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
            username = payload.get("sub")
            if username is None:
                raise credentials_exception
        except JWTError:
            raise credentials_exception
        user = accounts_db.get(username)
        if user is None:
            raise credentials_exception
        return user

def verify_any_token(token: str) -> Dict:
    if AUTH_MODE == "okta":
        return verify_okta_token(token)
    else:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
            username = payload.get("sub")
            if not username:
                raise HTTPException(status_code=401, detail="Invalid token")
            user = accounts_db.get(username)
            if not user:
                raise HTTPException(status_code=401, detail="User not found for token")
            return {"sub": username, "email": user.get("email")}
        except JWTError:
            raise HTTPException(status_code=401, detail="Invalid/expired token")

# ------------------------
# AUTH ROUTER (LOCAL only)
# ------------------------
auth_router = APIRouter(prefix="/auth", tags=["auth"])

@auth_router.post("/register", status_code=201)
def register(acc: AccountCreate):
    if AUTH_MODE == "okta":
        raise HTTPException(status_code=400, detail="Register is disabled in Okta mode.")
    if acc.username in accounts_db:
        raise HTTPException(status_code=400, detail="Username already exists")
    accounts_db[acc.username] = {
        "username": acc.username,
        "email": acc.email,
        "hashed_password": get_password_hash(acc.password),
    }
    return {"message": "User registered. Now call /auth/token to get a JWT."}

@auth_router.post("/token", response_model=Token)
def login(form: OAuth2PasswordRequestForm = Depends()):
    if AUTH_MODE == "okta":
        raise HTTPException(status_code=400, detail="Token endpoint is disabled in Okta mode.")
    user = authenticate_user(form.username, form.password)
    if not user:
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    token = create_access_token({"sub": user["username"]})
    return {"access_token": token, "token_type": "bearer"}

if AUTH_MODE == "local":
    app.include_router(auth_router)

# ------------------------
# Users DB (shared for APIs)
# ------------------------
users_db: Dict[int, Dict[str, Optional[str]]] = {
    1: {"id": 1, "name": "Alice", "email": "alice@example.com"},
    2: {"id": 2, "name": "Bob", "email": "bob@example.com"},
}
def next_id() -> int:
    return (max(users_db.keys()) + 1) if users_db else 1

# ------------------------
# v1 (no email)
# ------------------------
class UserInV1(BaseModel):
    name: str
class UserOutV1(BaseModel):
    id: int
    name: str
    links: Dict[str, str]
def v1_links(request: Request, user_id: int) -> Dict[str, str]:
    return {
        "self": request.url_for("v1_get_user", user_id=user_id),
        "update": request.url_for("v1_update_user", user_id=user_id),
        "delete": request.url_for("v1_delete_user", user_id=user_id),
        "list": request.url_for("v1_get_users"),
        "create": request.url_for("v1_create_user"),
    }
router_v1 = APIRouter(prefix="/api/v1", tags=["v1"], dependencies=[Depends(require_auth)])

@router_v1.get("/users", response_model=List[UserOutV1], name="v1_get_users")
def v1_get_users(request: Request):
    return [{"id": u["id"], "name": u["name"], "links": v1_links(request, u["id"])} for u in users_db.values()]

@router_v1.get("/users/{user_id}", response_model=UserOutV1, name="v1_get_user")
def v1_get_user(user_id: int, request: Request):
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="User not found")
    u = users_db[user_id]
    return {"id": u["id"], "name": u["name"], "links": v1_links(request, user_id)}

@router_v1.post("/users", response_model=UserOutV1, status_code=201, name="v1_create_user")
def v1_create_user(payload: UserInV1, request: Request):
    uid = next_id()
    users_db[uid] = {"id": uid, "name": payload.name, "email": "unset@example.local"}
    return {"id": uid, "name": payload.name, "links": v1_links(request, uid)}

@router_v1.put("/users/{user_id}", response_model=UserOutV1, name="v1_update_user")
def v1_update_user(user_id: int, payload: UserInV1, request: Request):
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="User not found")
    users_db[user_id]["name"] = payload.name
    u = users_db[user_id]
    return {"id": u["id"], "name": u["name"], "links": v1_links(request, user_id)}

@router_v1.delete("/users/{user_id}", name="v1_delete_user")
def v1_delete_user(user_id: int, request: Request):
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="User not found")
    del users_db[user_id]
    return {
        "message": f"User {user_id} deleted",
        "links": {"list": request.url_for("v1_get_users"), "create": request.url_for("v1_create_user")},
    }

# ------------------------
# v2 (with email)
# ------------------------
class UserInV2(BaseModel):
    name: str
    email: EmailStr
class UserOutV2(BaseModel):
    id: int
    name: str
    email: EmailStr
    links: Dict[str, str]
def v2_links(request: Request, user_id: int) -> Dict[str, str]:
    return {
        "self": request.url_for("v2_get_user", user_id=user_id),
        "update": request.url_for("v2_update_user", user_id=user_id),
        "delete": request.url_for("v2_delete_user", user_id=user_id),
        "list": request.url_for("v2_get_users"),
        "create": request.url_for("v2_create_user"),
    }
router_v2 = APIRouter(prefix="/api/v2", tags=["v2"], dependencies=[Depends(require_auth)])

@router_v2.get("/users", response_model=List[UserOutV2], name="v2_get_users")
def v2_get_users(request: Request):
    return [
        {"id": u["id"], "name": u["name"], "email": u["email"] or "unset@example.local", "links": v2_links(request, u["id"])}
        for u in users_db.values()
    ]

@router_v2.get("/users/{user_id}", response_model=UserOutV2, name="v2_get_user")
def v2_get_user(user_id: int, request: Request):
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="User not found")
    u = users_db[user_id]
    email = u["email"] or "unset@example.local"
    return {"id": u["id"], "name": u["name"], "email": email, "links": v2_links(request, user_id)}

@router_v2.post("/users", response_model=UserOutV2, status_code=201, name="v2_create_user")
def v2_create_user(payload: UserInV2, request: Request):
    uid = next_id()
    users_db[uid] = {"id": uid, "name": payload.name, "email": str(payload.email)}
    return {"id": uid, "name": payload.name, "email": str(payload.email), "links": v2_links(request, uid)}

@router_v2.put("/users/{user_id}", response_model=UserOutV2, name="v2_update_user")
def v2_update_user(user_id: int, payload: UserInV2, request: Request):
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="User not found")
    users_db[user_id]["name"] = payload.name
    users_db[user_id]["email"] = str(payload.email)
    u = users_db[user_id]
    return {"id": u["id"], "name": u["name"], "email": str(u["email"]), "links": v2_links(request, user_id)}

@router_v2.delete("/users/{user_id}", name="v2_delete_user")
def v2_delete_user(user_id: int, request: Request):
    if user_id not in users_db:
        raise HTTPException(status_code=404, detail="User not found")
    del users_db[user_id]
    return {
        "message": f"User {user_id} deleted",
        "links": {"list": request.url_for("v2_get_users"), "create": request.url_for("v2_create_user")},
    }

# ------------------------
# WebSocket Connection Manager
# ------------------------
class ConnectionManager:
    def __init__(self):
        self.rooms: Dict[str, List[WebSocket]] = defaultdict(list)
        self.user_of: Dict[int, str] = {}
        self.room_of: Dict[int, str] = {}

    async def connect(self, ws: WebSocket, room: str, username: str):
        if ws not in self.rooms[room]:
            self.rooms[room].append(ws)
        self.user_of[id(ws)] = username
        self.room_of[id(ws)] = room

    def disconnect(self, ws: WebSocket):
        wid = id(ws)
        room = self.room_of.get(wid)
        if room:
            try:
                self.rooms[room].remove(ws)
            except ValueError:
                pass
            if not self.rooms[room]:
                del self.rooms[room]
        self.user_of.pop(wid, None)
        self.room_of.pop(wid, None)

    async def broadcast(self, room: str, payload: dict):
        for ws in list(self.rooms.get(room, [])):
            try:
                await ws.send_json(payload)
            except Exception:
                self.disconnect(ws)

manager = ConnectionManager()

# ------------------------
# WebSocket endpoint
# ------------------------
@app.websocket("/ws")
async def ws_chat(websocket: WebSocket, room: str = Query("lobby"), token: Optional[str] = Query(None)):
    if not token:
        await websocket.close(code=1008)
        return
    try:
        claims = verify_any_token(token)
    except HTTPException:
        await websocket.close(code=1008)
        return

    username = claims.get("sub") or "user"
    await websocket.accept()
    await manager.connect(websocket, room, username)
    await manager.broadcast(room, {"system": f"{username} joined {room}"})

    try:
        while True:
            text = await websocket.receive_text()
            await manager.broadcast(room, {"room": room, "user": username, "message": text})
    except WebSocketDisconnect:
        manager.disconnect(websocket)
        await manager.broadcast(room, {"system": f"{username} left {room}"})

# ------------------------
# WS Demo Page
# ------------------------
@app.get("/ws-demo", response_class=HTMLResponse)
def ws_demo():
    return """
    <!doctype html>
    <html>
    <head><meta charset="utf-8"><title>WS Demo</title></head>
    <body>
      <h2>WebSocket Chat (JWT/Okta token required)</h2>
      <div>
        <label>Room: <input id="room" value="lobby"/></label>
      </div>
      <div style="margin-top:10px;">
        <label>Token: <input id="token" placeholder="Paste JWT here" style="width:520px;"/></label>
      </div>
      <div style="margin-top:10px;">
        <button id="connect">Connect</button>
        <button id="disconnect" disabled>Disconnect</button>
      </div>
      <div style="margin-top:10px;">
        <input id="msg" placeholder="Type message" style="width:400px;"/>
        <button id="send" disabled>Send</button>
      </div>
      <pre id="log" style="border:1px solid #ccc; padding:8px; height:260px; overflow:auto; margin-top:10px;"></pre>

      <script>
        let ws;
        const log = (m) => { const el = document.getElementById('log'); el.textContent += m + "\\n"; el.scrollTop = el.scrollHeight; };

        document.getElementById('connect').onclick = () => {
          const room = document.getElementById('room').value || 'lobby';
          const token = document.getElementById('token').value.trim();
          if (!token) { alert('Paste a JWT token first'); return; }
          ws = new WebSocket(`ws://${location.host}/ws?room=${encodeURIComponent(room)}&token=${encodeURIComponent(token)}`);
          ws.onopen = () => { log('[open] connected'); document.getElementById('send').disabled = false; document.getElementById('disconnect').disabled = false; };
          ws.onmessage = (ev) => log('[message] ' + ev.data);
          ws.onclose = () => { log('[close]'); document.getElementById('send').disabled = true; document.getElementById('disconnect').disabled = true; };
          ws.onerror = (e) => log('[error] ' + e);
        };

        document.getElementById('disconnect').onclick = () => { ws && ws.close(); };
        document.getElementById('send').onclick = () => {
          const m = document.getElementById('msg').value;
          if (ws && ws.readyState === WebSocket.OPEN) ws.send(m);
        };
      </script>
    </body>
    </html>
    """

# ------------------------
# ROOT + Routers
# ------------------------
@app.get("/", name="root")
def root():
    return {
        "message": f"Versioned API secured by {'Okta/Auth0' if AUTH_MODE=='okta' else 'local JWT'}. See /docs.",
        "auth_mode": AUTH_MODE,
        "links": {"v1_list": "/api/v1/users", "v2_list": "/api/v2/users", "ws_demo": "/ws-demo"},
    }

app.include_router(router_v1)
app.include_router(router_v2)






