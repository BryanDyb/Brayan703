from datetime import timedelta
import os
from functools import wraps

from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy import select
from flask_jwt_extended import (
    JWTManager, create_access_token, jwt_required, get_jwt_identity, get_jwt
)

from db import SessionLocal
from models import Usuario, Venta
from flask_cors import CORS

app = Flask(__name__)

# Config JWT...
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY", "cambia-esto-en-produccion")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=2)
jwt = JWTManager(app)

# === CORS ===
# Permite llamadas desde front local (ajusta origins si usas otro puerto)
CORS(
    app,
    resources={r"/*": {"origins": ["http://127.0.0.1:5500", "http://localhost:3000"]}},
    supports_credentials=False,
    allow_headers=["Content-Type", "Authorization"],
    expose_headers=["Content-Type", "Authorization"],
)


# === Configuración JWT ===
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY", "cambia-esto-en-produccion")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=2)
jwt = JWTManager(app)

# === Helpers ===
def json_required_keys(d: dict, keys: list[str]):
    """Valida que existan todas las llaves necesarias en el JSON."""
    faltan = [k for k in keys if d.get(k) in (None, "")]
    if faltan:
        return f"Faltan campos: {', '.join(faltan)}"
    return None

# === Decorador: solo admin ===
def admin_required(fn):
    @wraps(fn)
    @jwt_required()
    def wrapper(*args, **kwargs):
        claims = get_jwt()
        if claims.get("role") != "admin":
            return jsonify({"mensaje": "Solo administradores"}), 403
        return fn(*args, **kwargs)
    return wrapper

# ---------- Manejadores de error en JSON ----------
@app.errorhandler(404)
def not_found(_e):
    return jsonify({"mensaje": "Recurso no encontrado"}), 404

@app.errorhandler(405)
def method_not_allowed(_e):
    return jsonify({"mensaje": "Método no permitido para esta ruta"}), 405

@app.errorhandler(500)
def internal_error(e):
    return jsonify({"mensaje": "Error interno", "detalle": str(e)}), 500

# ---------- Salud ----------
@app.get("/")
def index():
    return jsonify({"status": "API OK con JWT"})

# ---------- Login ----------
@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    err = json_required_keys(data, ["username", "password"])
    if err:
        return jsonify({"mensaje": err}), 400

    username, password = data["username"], data["password"]

    db = SessionLocal()
    try:
        user = db.execute(select(Usuario).where(Usuario.username == username)).scalar_one_or_none()
        if not user or not check_password_hash(user.password, password):
            return jsonify({"mensaje": "Credenciales inválidas"}), 401

        token = create_access_token(
            identity=str(user.id),  # id como string -> evita 422
            additional_claims={"username": user.username, "role": user.rol}
        )
        return jsonify({"access_token": token})
    finally:
        db.close()

# ---------- Usuarios (público: alta simple) ----------
@app.post("/create_user")
def create_user_public():
    """Alta de usuario público (rol por defecto: usuario)."""
    data = request.get_json(silent=True) or {}
    err = json_required_keys(data, ["username", "password"])
    if err:
        return jsonify({"respuesta": err}), 400

    username = data["username"]
    password = data["password"]
    rol = data.get("rol", "usuario")

    db = SessionLocal()
    try:
        exists = db.execute(select(Usuario).where(Usuario.username == username)).scalar_one_or_none()
        if exists:
            return jsonify({"respuesta": "El username ya existe"}), 409

        nuevo = Usuario(username=username, password=generate_password_hash(password), rol=rol)
        db.add(nuevo)
        db.commit()
        return jsonify({"respuesta": "Usuario creado correctamente"}), 201
    except Exception as e:
        db.rollback()
        return jsonify({"respuesta": "Error al crear usuario", "detalle": str(e)}), 400
    finally:
        db.close()

# ---------- Usuarios (ADMIN) ----------
@app.get("/users")
@admin_required
def list_users():
    db = SessionLocal()
    try:
        rows = db.execute(select(Usuario.id, Usuario.username, Usuario.rol)).all()
        return jsonify([{"id": r.id, "username": r.username, "rol": r.rol} for r in rows])
    finally:
        db.close()

@app.post("/users")
@admin_required
def create_user_admin():
    """Alta de usuario por admin."""
    data = request.get_json(silent=True) or {}
    err = json_required_keys(data, ["username", "password"])
    if err:
        return jsonify({"mensaje": err}), 400

    username = data["username"]
    password = data["password"]
    rol = data.get("rol", "usuario")

    db = SessionLocal()
    try:
        exists = db.execute(select(Usuario).where(Usuario.username == username)).scalar_one_or_none()
        if exists:
            return jsonify({"mensaje": "username ya existe"}), 409

        u = Usuario(username=username, password=generate_password_hash(password), rol=rol)
        db.add(u)
        db.commit()
        return jsonify({"mensaje": "Usuario creado"}), 201
    except Exception as e:
        db.rollback()
        return jsonify({"mensaje": "Error", "detalle": str(e)}), 400
    finally:
        db.close()

# (Opcional) endpoints PUT/DELETE si los necesitas:
@app.put("/users/<int:user_id>")
@admin_required
def update_user_admin(user_id: int):
    data = request.get_json(silent=True) or {}
    db = SessionLocal()
    try:
        u = db.get(Usuario, user_id)
        if not u:
            return jsonify({"mensaje": "No encontrado"}), 404
        if "username" in data and data["username"]:
            u.username = data["username"]
        if "password" in data and data["password"]:
            u.password = generate_password_hash(data["password"])
        if "rol" in data and data["rol"]:
            u.rol = data["rol"]
        db.commit()
        return jsonify({"mensaje": "Actualizado"})
    except Exception as e:
        db.rollback()
        return jsonify({"mensaje": "Error", "detalle": str(e)}), 400
    finally:
        db.close()

@app.delete("/users/<int:user_id>")
@admin_required
def delete_user_admin(user_id: int):
    db = SessionLocal()
    try:
        u = db.get(Usuario, user_id)
        if not u:
            return jsonify({"mensaje": "No encontrado"}), 404
        db.delete(u)
        db.commit()
        return jsonify({"mensaje": "Eliminado"})
    finally:
        db.close()

# ---------- Ventas (PROTEGIDAS) ----------
@app.post("/crear_venta")
@jwt_required()
def crear_venta():
    user_id = int(get_jwt_identity())
    data = request.get_json(silent=True) or {}

    err = json_required_keys(data, ["concepto", "monto"])
    if err:
        return jsonify({"mensaje": err}), 400

    try:
        monto_num = float(data["monto"])
        if monto_num <= 0:
            return jsonify({"mensaje": "monto debe ser mayor a 0"}), 400
    except Exception:
        return jsonify({"mensaje": "monto debe ser numérico"}), 400

    db = SessionLocal()
    try:
        v = Venta(concepto=data["concepto"], monto=monto_num, username_id=user_id)
        db.add(v)
        db.commit()
        return jsonify({"mensaje": "Venta creada"})
    except Exception as e:
        db.rollback()
        return jsonify({"mensaje": "Error al crear venta", "detalle": str(e)}), 400
    finally:
        db.close()

@app.get("/mis_ventas")
@jwt_required()
def mis_ventas():
    user_id = int(get_jwt_identity())
    claims = get_jwt()
    username = claims.get("username")

    db = SessionLocal()
    try:
        ventas = db.execute(select(Venta).where(Venta.username_id == user_id)).scalars().all()
        payload = [{
            "id": v.id,
            "fecha": v.fecha.isoformat(),
            "concepto": v.concepto,
            "monto": float(v.monto),
        } for v in ventas]
        return jsonify({"usuario": username, "ventas": payload})
    finally:
        db.close()

# ---------- Endpoint del PDF (PROTEGIDO) ----------
@app.post("/obtener_venta")
@jwt_required()
def obtener_venta():
    data = request.get_json(silent=True) or {}
    err = json_required_keys(data, ["username"])
    if err:
        return jsonify({"mensaje": err}), 400

    username = data["username"]

    db = SessionLocal()
    try:
        user = db.execute(select(Usuario).where(Usuario.username == username)).scalar_one_or_none()
        if not user:
            return jsonify({"mensaje": "Usuario no encontrado", "ventas": []}), 404

        ventas = db.execute(select(Venta).where(Venta.username_id == user.id)).scalars().all()
        payload = [{
            "id": v.id,
            "fecha": v.fecha.isoformat(),
            "concepto": v.concepto,
            "monto": float(v.monto),
            "username_id": v.username_id
        } for v in ventas]
        return jsonify({"usuario": username, "ventas": payload})
    finally:
        db.close()

if __name__ == "__main__":
    # Escucha en todas las interfaces (útil con WSL/VM) y puerto 5000
    app.run(host="0.0.0.0", port=5000, debug=True)
