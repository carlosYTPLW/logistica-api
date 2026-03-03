from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Header, Depends
from passlib.context import CryptContext
import pymysql
import os
import time
import jwt

# 🔐 Configuración
APP_SECRET = "SECRETO_SUPER_LARGO_CAMBIAR"
JWT_ALG = "HS256"

DB_HOST = "localhost"
DB_USER = "root"
DB_PASS = "root"
DB_NAME = "PyBD"

UPLOAD_DIR = "uploads"

pwd = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
app = FastAPI(title="Logistica API Python")

# =========================
# 🔹 Conexión MySQL
# =========================
def db():
    return pymysql.connect(
        host=DB_HOST,
        user=DB_USER,
        password=DB_PASS,
        database=DB_NAME,
        cursorclass=pymysql.cursors.DictCursor
    )

# =========================
# 🔹 Inicializar carpeta
# =========================
def init():
    os.makedirs(UPLOAD_DIR, exist_ok=True)

init()

# =========================
# 🔹 Crear token
# =========================
def make_token(user_id: int):
    payload = {"uid": user_id, "iat": int(time.time())}
    return jwt.encode(payload, APP_SECRET, algorithm=JWT_ALG)

# =========================
# 🔹 Validar token
# =========================
def require_auth(authorization: str | None = Header(default=None)):
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing token")
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Invalid auth header")

    token = authorization.split(" ", 1)[1].strip()
    try:
        data = jwt.decode(token, APP_SECRET, algorithms=[JWT_ALG])
        return int(data["uid"])
    except Exception:
        raise HTTPException(status_code=401, detail="Bad token")

# =========================
# 🔹 Login
# =========================
@app.post("/login")
def login(correo: str = Form(...), password: str = Form(...)):

    connection = db()
    try:
        with connection.cursor() as cursor:
            sql = "SELECT id, nombre, traker_id, password FROM repartidores_registro WHERE correo=%s LIMIT 1"
            cursor.execute(sql, (correo,))
            user = cursor.fetchone()

        if not user:
            raise HTTPException(status_code=401, detail="Credenciales incorrectas")

        if not pwd.verify(password, user["password"]):
            raise HTTPException(status_code=401, detail="Credenciales incorrectas")

        token = make_token(user["id"])

        return {
            "ok": True,
            "token": token,
            "id": user["id"],
            "nombre": user["nombre"],
            "traker_id": user["traker_id"]
        }

    finally:
        connection.close()

# =========================
# 🔹 Registro
# =========================
@app.post("/register")
def register(
    nombre: str = Form(...),
    correo: str = Form(...),
    password: str = Form(...),
    traker_id: str = Form(...)
):

    print("----- DEBUG REGISTER -----")
    print("PASSWORD RAW:", password)
    print("PASSWORD LENGTH CHARS:", len(password))
    print("PASSWORD LENGTH BYTES:", len(password.encode("utf-8")))
    print("--------------------------")

    connection = db()
    try:
        with connection.cursor() as cursor:
            sql = "INSERT INTO repartidores_registro (nombre, correo, password, traker_id) VALUES (%s,%s,%s,%s)"
            cursor.execute(sql, (
                nombre,
                correo,
                pwd.hash(password),
                traker_id
            ))
        connection.commit()

        return {"ok": True, "msg": "Usuario registrado"}

    except pymysql.err.IntegrityError:
        raise HTTPException(status_code=409, detail="Correo ya registrado")

    finally:
        connection.close()

# =========================
# 🔹 Subida de imagen
# =========================
@app.post("/upload")
async def upload(
    photo: UploadFile = File(...),
    user_id: int = Depends(require_auth),
    tipo: str = Form("EVIDENCIA")
):

    content_type = (photo.content_type or "").lower()
    if content_type not in ("image/jpeg", "image/png", "image/webp"):
        raise HTTPException(status_code=400, detail="Formato inválido")

    data = await photo.read()

    if len(data) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Imagen demasiado grande")

    ext = {
        "image/jpeg": "jpg",
        "image/png": "png",
        "image/webp": "webp"
    }[content_type]

    filename = f"{user_id}_{int(time.time())}_{os.urandom(4).hex()}.{ext}"
    path = os.path.join(UPLOAD_DIR, filename)

    with open(path, "wb") as f:
        f.write(data)

    return {"ok": True, "path": path}

