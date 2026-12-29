import os, re, json, hmac, hashlib, secrets, time, datetime as dt
from zoneinfo import ZoneInfo
from typing import Optional, List
import jwt
import csv, io
from sqlalchemy.exc import IntegrityError
from fastapi import FastAPI, Depends, HTTPException, Header, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Boolean, ForeignKey, Text, inspect, text
from sqlalchemy.orm import sessionmaker, declarative_base, relationship, Session, selectinload

BASE = os.path.dirname(os.path.abspath(__file__))
TZ = ZoneInfo("America/Lima")
UTC = dt.timezone.utc
SECRET = os.getenv("SECRET_KEY", "cambia-esto-en-render")
DB = os.getenv("DATABASE_URL", "sqlite:///./micaja.db")
if DB.startswith("postgres://"):
    DB = DB.replace("postgres://", "postgresql://", 1)
if DB.startswith("postgresql://"):  # fuerza el driver psycopg2 que instalamos
    DB = DB.replace("postgresql://", "postgresql+psycopg2://", 1)
engine = create_engine(DB, pool_pre_ping=True,
                       connect_args={"check_same_thread": False} if DB.startswith("sqlite") else {})
SL = sessionmaker(bind=engine, autoflush=False)
Base = declarative_base()
ADMIN_KEY = os.getenv("ADMIN_KEY")
TRIAL_DIAS = 14
if SECRET == "cambia-esto-en-render" and not DB.startswith("sqlite"):
    raise RuntimeError("Define la variable SECRET_KEY antes de publicar")


def now_utc():
    return dt.datetime.now(UTC).replace(tzinfo=None)


class Negocio(Base):
    __tablename__ = "pv_negocios"
    id = Column(Integer, primary_key=True)
    nombre = Column(String(120))
    email = Column(String(160), unique=True, index=True)
    pw = Column(String(200))
    plan_hasta = Column(DateTime)
    tema = Column(Text)


class Producto(Base):
    __tablename__ = "pv_productos"
    id = Column(Integer, primary_key=True)
    negocio_id = Column(Integer, ForeignKey("pv_negocios.id"), index=True)
    nombre = Column(String(120))
    precio = Column(Float)
    costo = Column(Float, nullable=True)
    activo = Column(Boolean, default=True)


class Venta(Base):
    __tablename__ = "pv_ventas"
    id = Column(Integer, primary_key=True)
    negocio_id = Column(Integer, ForeignKey("pv_negocios.id"), index=True)
    fecha = Column(DateTime, default=now_utc, index=True)
    total = Column(Float, default=0)
    ganancia = Column(Float, default=0)
    sin_costo = Column(Float, default=0)
    metodo = Column(String(20), default="efectivo")
    anulada = Column(Boolean, default=False)
    cid = Column(String(40))
    items = relationship("Item", cascade="all,delete-orphan")


class Item(Base):
    __tablename__ = "pv_items"
    id = Column(Integer, primary_key=True)
    venta_id = Column(Integer, ForeignKey("pv_ventas.id"), index=True)
    nombre = Column(String(120))
    cantidad = Column(Integer, default=1)
    precio = Column(Float)
    costo = Column(Float, nullable=True)


Base.metadata.create_all(engine)


def migrar():
    cols = {c["name"] for c in inspect(engine).get_columns("pv_negocios")}
    if "plan_hasta" not in cols:
        with engine.begin() as cx:
            cx.execute(text("ALTER TABLE pv_negocios ADD COLUMN plan_hasta TIMESTAMP"))
            cx.execute(text("UPDATE pv_negocios SET plan_hasta = :d"), {"d": now_utc() + dt.timedelta(days=TRIAL_DIAS)})
    if "tema" not in cols:
        with engine.begin() as cx:
            cx.execute(text("ALTER TABLE pv_negocios ADD COLUMN tema TEXT"))
    vc = {c["name"] for c in inspect(engine).get_columns("pv_ventas")}
    with engine.begin() as cx:
        if "cid" not in vc:
            cx.execute(text("ALTER TABLE pv_ventas ADD COLUMN cid VARCHAR(40)"))
        cx.execute(text("CREATE INDEX IF NOT EXISTS ix_v_neg_fecha ON pv_ventas (negocio_id, fecha)"))
        cx.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_v_neg_cid ON pv_ventas (negocio_id, cid)"))


migrar()
app = FastAPI(title="Mi Caja", docs_url=None, redoc_url=None, openapi_url=None)


def db():
    s = SL()
    try:
        yield s
    finally:
        s.close()


def hp(p, salt=None, it=600_000):
    salt = salt or secrets.token_hex(8)
    h = hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), it).hex()
    return f"pbkdf2${it}${salt}${h}"


def vp(p, stored):
    x = stored.split("$")
    if x[0] == "pbkdf2":
        return hmac.compare_digest(hp(p, x[2], int(x[1])), stored)
    h = hashlib.pbkdf2_hmac("sha256", p.encode(), x[0].encode(), 100_000).hex()  # formato antiguo
    return hmac.compare_digest(f"{x[0]}${h}", stored)


def token(n):
    exp = dt.datetime.now(UTC) + dt.timedelta(days=90)
    return jwt.encode({"nid": n.id, "exp": exp}, SECRET, algorithm="HS256")


def me(authorization: str = Header(None), s: Session = Depends(db)):
    try:
        nid = jwt.decode((authorization or "").replace("Bearer ", ""), SECRET, algorithms=["HS256"])["nid"]
    except Exception:
        raise HTTPException(401, "Sesión inválida")
    n = s.get(Negocio, nid)
    if not n:
        raise HTTPException(401, "Sesión inválida")
    return n


@app.middleware("http")
async def cabeceras(request, call_next):
    r = await call_next(request)
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "same-origin"
    r.headers["Strict-Transport-Security"] = "max-age=31536000"
    return r


_hits = {}


def limite(request: Request, clave, maximo, seg):
    ip = ((request.headers.get("x-forwarded-for") or "").split(",")[-1].strip()
          or (request.client.host if request.client else "?"))  # último salto: lo agrega el proxy, no el cliente
    if len(_hits) > 5000:
        _hits.clear()
    k, t = f"{clave}:{ip}", time.time()
    h = [x for x in _hits.get(k, []) if t - x < seg]
    if len(h) >= maximo:
        raise HTTPException(429, "Demasiados intentos. Espera unos minutos e intenta de nuevo")
    h.append(t)
    _hits[k] = h


def me_pago(n=Depends(me)):
    if n.plan_hasta and n.plan_hasta < now_utc():
        raise HTTPException(402, "Tu prueba o plan terminó. Escríbenos para activarlo y seguir registrando ventas")
    return n


class Reg(BaseModel):
    nombre: str = Field(max_length=120)
    email: str = Field(max_length=160)
    password: str = Field(max_length=200)
    acepto: bool = False


class Login(BaseModel):
    email: str = Field(max_length=160)
    password: str = Field(max_length=200)


class ProdIn(BaseModel):
    nombre: str = Field(max_length=120)
    precio: float = Field(ge=0, lt=1e7)
    costo: Optional[float] = Field(None, ge=0, lt=1e7)


class ItemIn(BaseModel):
    producto_id: int
    cantidad: int = Field(1, ge=1, le=9999)


class VentaIn(BaseModel):
    items: List[ItemIn] = Field(default=[], max_length=200)
    monto: Optional[float] = Field(None, gt=0, lt=1e7)
    metodo: str = Field("efectivo", max_length=20)
    fecha: Optional[str] = Field(None, max_length=40)
    cid: Optional[str] = Field(None, max_length=40)


@app.post("/api/registro")
def registro(d: Reg, request: Request, s: Session = Depends(db)):
    limite(request, "reg", 10, 3600)
    if not d.acepto:
        raise HTTPException(400, "Debes aceptar los términos y la política de privacidad")
    email = d.email.strip().lower()
    if "@" not in email:
        raise HTTPException(400, "Escribe un correo válido")
    if len(d.password) < 6 or not d.nombre.strip():
        raise HTTPException(400, "Completa el nombre y usa una contraseña de 6 o más caracteres")
    if s.query(Negocio).filter_by(email=email).first():
        raise HTTPException(400, "Ese correo ya tiene una cuenta")
    n = Negocio(nombre=d.nombre.strip(), email=email, pw=hp(d.password),
               plan_hasta=now_utc() + dt.timedelta(days=TRIAL_DIAS))
    s.add(n)
    try:
        s.commit()
    except IntegrityError:
        s.rollback()
        raise HTTPException(400, "Ese correo ya tiene una cuenta")
    return {"id": n.id, "token": token(n), "nombre": n.nombre}


@app.post("/api/login")
def login(d: Login, request: Request, s: Session = Depends(db)):
    limite(request, "login", 10, 600)
    n = s.query(Negocio).filter_by(email=d.email.strip().lower()).first()
    if not n or not vp(d.password, n.pw):
        raise HTTPException(400, "Correo o contraseña incorrectos")
    if not n.pw.startswith("pbkdf2$"):  # sube el hash antiguo al formato nuevo
        n.pw = hp(d.password)
        s.commit()
    return {"id": n.id, "token": token(n), "nombre": n.nombre}


def pj(p):
    return {"id": p.id, "nombre": p.nombre, "precio": p.precio, "costo": p.costo}


@app.get("/api/productos")
def productos(n=Depends(me), s: Session = Depends(db)):
    q = s.query(Producto).filter_by(negocio_id=n.id, activo=True).order_by(Producto.nombre)
    return [pj(p) for p in q]


@app.post("/api/productos")
def crear_prod(d: ProdIn, n=Depends(me_pago), s: Session = Depends(db)):
    if not d.nombre.strip() or d.precio < 0:
        raise HTTPException(400, "Revisa el nombre y el precio")
    p = Producto(negocio_id=n.id, nombre=d.nombre.strip(), precio=d.precio, costo=d.costo)
    s.add(p); s.commit()
    return pj(p)


def get_prod(s, n, pid):
    p = s.get(Producto, pid)
    if not p or p.negocio_id != n.id:
        raise HTTPException(404, "Producto no encontrado")
    return p


@app.put("/api/productos/{pid}")
def editar_prod(pid: int, d: ProdIn, n=Depends(me_pago), s: Session = Depends(db)):
    if not d.nombre.strip():
        raise HTTPException(400, "Revisa el nombre y el precio")
    p = get_prod(s, n, pid)
    p.nombre, p.precio, p.costo = d.nombre.strip(), d.precio, d.costo
    s.commit()
    return pj(p)


@app.delete("/api/productos/{pid}")
def borrar_prod(pid: int, n=Depends(me_pago), s: Session = Depends(db)):
    get_prod(s, n, pid).activo = False
    s.commit()
    return {"ok": True}


@app.post("/api/ventas")
def crear_venta(d: VentaIn, n=Depends(me_pago), s: Session = Depends(db)):
    def previa():
        e = d.cid and s.query(Venta).filter_by(negocio_id=n.id, cid=d.cid).first()
        return {"id": e.id, "total": e.total, "ganancia": e.ganancia} if e else None
    if previa():  # reintento de una venta ya guardada: no se duplica
        return previa()
    v = Venta(negocio_id=n.id, metodo=d.metodo, total=0, ganancia=0, sin_costo=0, cid=d.cid)
    if d.fecha:  # ventas guardadas sin internet conservan su hora real (máx. 7 días atrás)
        try:
            f = dt.datetime.fromisoformat(d.fecha.replace("Z", "+00:00"))
            f = f.astimezone(UTC).replace(tzinfo=None) if f.tzinfo else f
            if now_utc() - dt.timedelta(days=7) <= f <= now_utc() + dt.timedelta(minutes=5):
                v.fecha = f
        except ValueError:
            pass
    if d.monto is not None:
        if d.monto <= 0:
            raise HTTPException(400, "El monto debe ser mayor a 0")
        v.items.append(Item(nombre="Venta rápida", cantidad=1, precio=d.monto, costo=None))
    for i in d.items:
        p = get_prod(s, n, i.producto_id)
        v.items.append(Item(nombre=p.nombre, cantidad=max(1, i.cantidad), precio=p.precio, costo=p.costo))
    if not v.items:
        raise HTTPException(400, "La venta está vacía")
    for it in v.items:
        sub = it.precio * it.cantidad
        v.total += sub
        if it.costo is None:
            v.sin_costo += sub
        else:
            v.ganancia += (it.precio - it.costo) * it.cantidad
    v.total, v.ganancia, v.sin_costo = round(v.total, 2), round(v.ganancia, 2), round(v.sin_costo, 2)
    s.add(v)
    try:
        s.commit()
    except IntegrityError:
        s.rollback()
        return previa()
    return {"id": v.id, "total": v.total, "ganancia": v.ganancia}


def local_dt(f):
    return f.replace(tzinfo=UTC).astimezone(TZ)


def utc_range(d0, d1):
    a = dt.datetime.combine(d0, dt.time.min, TZ).astimezone(UTC).replace(tzinfo=None)
    b = dt.datetime.combine(d1 + dt.timedelta(days=1), dt.time.min, TZ).astimezone(UTC).replace(tzinfo=None)
    return a, b


@app.get("/api/ventas")
def ventas(n=Depends(me), s: Session = Depends(db)):
    q = (s.query(Venta).options(selectinload(Venta.items)).filter_by(negocio_id=n.id, anulada=False)
         .order_by(Venta.fecha.desc()).limit(30))
    out = []
    for v in q:
        l = local_dt(v.fecha)
        out.append({"id": v.id, "fecha": l.date().isoformat(), "hora": l.strftime("%H:%M"),
                    "total": v.total, "metodo": v.metodo,
                    "detalle": ", ".join(f"{i.cantidad}x {i.nombre}" for i in v.items)})
    return out


@app.delete("/api/ventas/{vid}")
def anular(vid: int, n=Depends(me_pago), s: Session = Depends(db)):
    v = s.get(Venta, vid)
    if not v or v.negocio_id != n.id:
        raise HTTPException(404, "Venta no encontrada")
    v.anulada = True
    s.commit()
    return {"ok": True}


@app.get("/api/resumen")
def resumen(dias: int = 7, n=Depends(me), s: Session = Depends(db)):
    dias = max(1, min(dias, 90))
    hoy = dt.datetime.now(TZ).date()
    ini = hoy - dt.timedelta(days=dias - 1)
    desde = min(ini, hoy - dt.timedelta(days=1))
    a, b = utc_range(desde, hoy)
    vs = s.query(Venta).filter(Venta.negocio_id == n.id, Venta.anulada == False,
                               Venta.fecha >= a, Venta.fecha < b).all()
    por = {}
    for v in vs:
        x = por.setdefault(local_dt(v.fecha).date(), {"total": 0, "ganancia": 0, "sin_costo": 0, "num": 0})
        x["total"] += v.total; x["ganancia"] += v.ganancia; x["sin_costo"] += v.sin_costo; x["num"] += 1

    def dia(d):
        x = por.get(d, {"total": 0, "ganancia": 0, "sin_costo": 0, "num": 0})
        return {"fecha": d.isoformat(), **{k: (round(val, 2) if k != "num" else val) for k, val in x.items()}}

    serie = [dia(ini + dt.timedelta(days=i)) for i in range(dias)]
    ids = [v.id for v in vs if local_dt(v.fecha).date() >= ini]
    top = {}
    if ids:
        for it in s.query(Item).filter(Item.venta_id.in_(ids)):
            t = top.setdefault(it.nombre, {"nombre": it.nombre, "cantidad": 0, "total": 0})
            t["cantidad"] += it.cantidad; t["total"] += it.precio * it.cantidad
    top = sorted(top.values(), key=lambda t: -t["total"])[:5]
    return {"hoy": dia(hoy), "ayer": dia(hoy - dt.timedelta(days=1)), "serie": serie, "top": top}


@app.get("/api/yo")
def yo(n=Depends(me)):
    dias = 999
    if n.plan_hasta:
        dias = max(0, int(-(-(n.plan_hasta - now_utc()).total_seconds() // 86400)))
    return {"id": n.id, "nombre": n.nombre, "dias_plan": dias, "whatsapp": os.getenv("WHATSAPP", ""), "precio": os.getenv("PLAN_TEXTO", ""),
            "tema": _tema(n)}


def _csv(x):
    x = str(x)
    return "'" + x if x[:1] in ("=", "+", "-", "@") else x


@app.get("/api/exportar")
def exportar(n=Depends(me), s: Session = Depends(db)):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["fecha", "hora", "metodo", "total", "detalle"])
    q = s.query(Venta).options(selectinload(Venta.items)).filter_by(negocio_id=n.id, anulada=False).order_by(Venta.fecha)
    for v in q:
        l = local_dt(v.fecha)
        w.writerow([l.date().isoformat(), l.strftime("%H:%M"), _csv(v.metodo), v.total,
                    _csv("; ".join(f"{i.cantidad}x {i.nombre}" for i in v.items))])
    return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="mis-ventas.csv"'})


@app.delete("/api/cuenta")
def borrar_cuenta(n=Depends(me), s: Session = Depends(db)):
    ids = [i for (i,) in s.query(Venta.id).filter_by(negocio_id=n.id)]
    for k in range(0, len(ids), 500):
        s.query(Item).filter(Item.venta_id.in_(ids[k:k + 500])).delete(synchronize_session=False)
    s.query(Venta).filter_by(negocio_id=n.id).delete()
    s.query(Producto).filter_by(negocio_id=n.id).delete()
    s.delete(n)
    s.commit()
    return {"ok": True}


HEX = re.compile(r"^#[0-9a-fA-F]{6}$")


class Tema(BaseModel):
    preset: str = "custom"
    primary: str
    secondary: str
    accent: str
    surface: str
    modo: str = "claro"


def _tema(n):
    try:
        return json.loads(n.tema) if n.tema else None
    except ValueError:
        return None


@app.put("/api/tema")
def guardar_tema(d: Tema, n=Depends(me), s: Session = Depends(db)):
    if not all(HEX.match(c) for c in (d.primary, d.secondary, d.accent, d.surface)) or d.modo not in ("claro", "oscuro", "auto"):
        raise HTTPException(400, "Colores inválidos")
    d.preset = d.preset[:20]
    n.tema = json.dumps(d.model_dump())
    s.commit()
    return d.model_dump()


@app.get("/health")
def health(s: Session = Depends(db)):
    s.execute(text("select 1"))
    return {"ok": True}


def admin(request: Request, x_admin_key: str = Header(None)):
    limite(request, "adm", 10, 600)
    if not ADMIN_KEY or not x_admin_key or not hmac.compare_digest(x_admin_key, ADMIN_KEY):
        raise HTTPException(403, "No autorizado")


class Ext(BaseModel):
    dias: int = 30


class Clave(BaseModel):
    password: str


@app.get("/api/admin/negocios")
def adm_lista(_=Depends(admin), s: Session = Depends(db)):
    return [{"id": n.id, "nombre": n.nombre, "email": n.email,
             "plan_hasta": n.plan_hasta.isoformat() if n.plan_hasta else None}
            for n in s.query(Negocio).order_by(Negocio.id)]


@app.post("/api/admin/negocios/{nid}/extender")
def adm_ext(nid: int, d: Ext, _=Depends(admin), s: Session = Depends(db)):
    n = s.get(Negocio, nid)
    if not n:
        raise HTTPException(404, "No existe")
    n.plan_hasta = max(n.plan_hasta or now_utc(), now_utc()) + dt.timedelta(days=d.dias)
    s.commit()
    return {"plan_hasta": n.plan_hasta.isoformat()}


@app.post("/api/admin/negocios/{nid}/clave")
def adm_clave(nid: int, d: Clave, _=Depends(admin), s: Session = Depends(db)):
    n = s.get(Negocio, nid)
    if not n or len(d.password) < 6:
        raise HTTPException(400, "Negocio inexistente o clave muy corta")
    n.pw = hp(d.password)
    s.commit()
    return {"ok": True}


# Archivos de la app incluidos dentro de main.py (así no dependes de la carpeta static)
ARCHIVOS = {'index.html': '<!doctype html>\n<html lang="es"><head><meta charset="utf-8">\n<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">\n<meta name="theme-color" content="#1B1F3B"><link rel="manifest" href="/manifest.json">\n<link rel="icon" href="/static/icon.svg"><title>Mi Caja</title>\n<link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@400;600;800&display=swap" rel="stylesheet">\n<script src="https://cdn.tailwindcss.com"></script>\n<style>\n/* ===== Tokens de diseño. Los --brand-* los inyecta StoreTheme según la tienda activa ===== */\n:root{\n  --brand-primary:#F2A900;--brand-primary-hover:#D99700;--brand-secondary:#1B1F3B;--brand-surface:#F5F3EE;--brand-accent:#F2A900;\n  --brand-text-on-primary:#111111;--brand-text-on-secondary:#FFFFFF;--brand-primary-ink:#8A5F00;--accent-on-secondary:#F2A900;\n  --bg:var(--brand-surface);--card:#FFFFFF;--text:#1B1F3B;--muted:#6B6F85;--line:#E3DFD5;--danger:#B3261E;--warn:#9A5B00;\n  --r:1.1rem;--shadow:0 1px 2px rgba(0,0,0,.05),0 6px 18px rgba(0,0,0,.06);--t:.12s}\n[data-mode=dark]{--bg:#0F1115;--card:#1A1D24;--text:#EEF0F5;--muted:#9AA0B4;--line:#2A2E38;--shadow:0 1px 2px rgba(0,0,0,.5);--danger:#FF8A80;--warn:#FFB74D}\nhtml{color-scheme:light}[data-mode=dark]{color-scheme:dark}\nbody{font-family:\'Bricolage Grotesque\',system-ui,sans-serif;background:var(--bg);color:var(--text);font-variant-numeric:tabular-nums;font-feature-settings:"tnum";-webkit-tap-highlight-color:transparent;transition:background var(--t)}\n.mut{color:var(--muted)}\n.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow);padding:1.1rem;transition:transform var(--t),border-color var(--t),box-shadow var(--t)}\n.hero{background:var(--brand-secondary);color:var(--brand-text-on-secondary);border:1px solid color-mix(in srgb,var(--brand-text-on-secondary) 12%,transparent);border-radius:1.5rem;padding:1.25rem;box-shadow:var(--shadow)}\n.hero .big{color:var(--accent-on-secondary)}\n.btn{background:var(--brand-primary);color:var(--brand-text-on-primary);font-weight:800;border-radius:1rem;padding:.9rem 1.2rem;text-align:center;transition:background var(--t),transform var(--t),opacity var(--t)}\n.btn:hover{background:var(--brand-primary-hover)}.btn:disabled{opacity:.55;pointer-events:none}\n.press:active,.btn:active,.kb:active,.chip:active{transform:scale(.96)}\n.inp{width:100%;background:var(--card);color:var(--text);border:1.5px solid var(--line);border-radius:1rem;padding:.85rem 1rem;margin-bottom:.6rem;font-size:1rem;transition:border-color var(--t),box-shadow var(--t)}\n.inp:focus{outline:none;border-color:var(--brand-primary-ink);box-shadow:0 0 0 3px color-mix(in srgb,var(--brand-primary) 28%,transparent)}\n.chip{display:inline-flex;align-items:center;gap:.4rem;padding:.45rem .9rem;border-radius:9999px;border:1px solid var(--line);background:var(--card);font-weight:700;font-size:.875rem;transition:transform var(--t),background var(--t)}\n.chip.on{background:var(--brand-secondary);color:var(--brand-text-on-secondary);border-color:var(--brand-secondary)}\n.chip i{width:.8rem;height:.8rem;border-radius:50%;display:inline-block}\n.qty{position:absolute;top:.5rem;right:.5rem;background:var(--brand-primary);color:var(--brand-text-on-primary);font-size:.75rem;font-weight:800;border-radius:9999px;padding:0 .5rem}\n.kb{background:var(--card);border:1px solid var(--line);color:var(--text);border-radius:1rem;font-size:1.4rem;font-weight:800;transition:transform var(--t),background var(--t)}\n.kp{background:var(--brand-secondary);color:var(--brand-text-on-secondary);border-color:var(--brand-secondary)}\n.navb{flex:1;padding:.5rem 0;font-size:.75rem;color:var(--muted);transition:color var(--t)}.navb.on{color:var(--brand-primary-ink);font-weight:800}\n.kbd{display:inline-block;font-size:.65rem;font-weight:700;border:1px solid currentColor;border-radius:.35rem;padding:0 .3rem;margin-left:.35rem;opacity:.65}\n@media (pointer:coarse){.kbd{display:none}}\nbutton:focus-visible,a:focus-visible{outline:3px solid var(--brand-primary-ink);outline-offset:2px}\n@keyframes pop{0%{transform:scale(.94)}60%{transform:scale(1.04)}100%{transform:scale(1)}}.pop{animation:pop .14s ease-out}\n@keyframes up{from{transform:translateY(22px);opacity:0}to{transform:none;opacity:1}}.up{animation:up .15s ease-out}\n@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}\n</style></head>\n<body>\n<div id="banner" class="max-w-md mx-auto"></div>\n<div id="app" class="max-w-md mx-auto min-h-screen pb-24"></div>\n<div id="bar"></div>\n<nav id="nav" class="fixed bottom-0 inset-x-0 max-w-md mx-auto border-t flex" style="background:var(--card);border-color:var(--line);padding-bottom:env(safe-area-inset-bottom)"></nav>\n<div id="toast" class="fixed top-4 inset-x-0 mx-auto w-max max-w-[90%] rounded-full px-5 py-2 text-sm font-semibold z-[60] hidden" style="background:var(--brand-secondary);color:var(--brand-text-on-secondary)"></div>\n<script>\nconst $=s=>document.querySelector(s);\n/* ===== Utilidades de color y contraste (WCAG) ===== */\nconst hexRGB=h=>[1,3,5].map(i=>parseInt(h.slice(i,i+2),16));\nconst lum=h=>{const[r,g,b]=hexRGB(h).map(v=>{v/=255;return v<=.03928?v/12.92:((v+.055)/1.055)**2.4});return .2126*r+.7152*g+.0722*b};\nconst ratio=(a,b)=>{const x=lum(a),y=lum(b);return(Math.max(x,y)+.05)/(Math.min(x,y)+.05)};\nconst onColor=h=>ratio(h,\'#FFFFFF\')>=ratio(h,\'#111111\')?\'#FFFFFF\':\'#111111\';\nconst mix=(h,t,p)=>\'#\'+hexRGB(h).map((v,i)=>Math.round(v+(hexRGB(t)[i]-v)*p).toString(16).padStart(2,\'0\')).join(\'\');\nfunction ink(h,bg,min=4.5){let c=h,t=lum(bg)>.5?\'#000000\':\'#FFFFFF\',i=0;while(ratio(c,bg)<min&&i++<12)c=mix(c,t,.12);return c}\n/* ===== StoreTheme: proveedor de tema por tienda (equivale a StoreThemeProvider + useStoreTheme) ===== */\nconst StoreTheme=(()=>{\n  const PRESETS={\n    mica:{nombre:\'Mi Caja\',primary:\'#F2A900\',secondary:\'#1B1F3B\',accent:\'#F2A900\',surface:\'#F5F3EE\'},\n    retail:{nombre:\'Retail moderno\',primary:\'#2563EB\',secondary:\'#0F172A\',accent:\'#38BDF8\',surface:\'#F1F5F9\'},\n    salud:{nombre:\'Farmacia / Salud\',primary:\'#0E9F6E\',secondary:\'#064E3B\',accent:\'#6EE7B7\',surface:\'#F0FDF4\'},\n    cafe:{nombre:\'Cafetería\',primary:\'#B45309\',secondary:\'#3B2314\',accent:\'#FBBF24\',surface:\'#FAF5EF\'}};\n  const {nombre,...BASE}=PRESETS.mica,DEF={preset:\'mica\',modo:\'claro\',...BASE},K=[\'primary\',\'secondary\',\'accent\',\'surface\'];\n  const valid=t=>t&&K.every(k=>/^#[0-9a-f]{6}$/i.test(t[k]||\'\'));\n  const mq=matchMedia(\'(prefers-color-scheme: dark)\'),subs=new Set();let saved,cur;\n  function apply(t){\n    const dark=t.modo===\'oscuro\'||(t.modo===\'auto\'&&mq.matches),r=document.documentElement;\n    r.dataset.mode=dark?\'dark\':\'light\';\n    const v={\'--brand-primary\':t.primary,\'--brand-primary-hover\':mix(t.primary,lum(t.primary)>.15?\'#000000\':\'#FFFFFF\',.12),\n      \'--brand-secondary\':t.secondary,\'--brand-surface\':t.surface,\'--brand-accent\':t.accent,\n      \'--brand-text-on-primary\':onColor(t.primary),\'--brand-text-on-secondary\':onColor(t.secondary),\n      \'--brand-primary-ink\':ink(t.primary,dark?\'#1A1D24\':\'#FFFFFF\'),\'--accent-on-secondary\':ink(t.accent,t.secondary,3)};\n    for(const k in v)r.style.setProperty(k,v[k]);\n    document.querySelector(\'meta[name=theme-color]\')?.setAttribute(\'content\',t.secondary);\n    subs.forEach(f=>f(t))}\n  mq.addEventListener?.(\'change\',()=>cur&&apply(cur));\n  return{PRESETS,\n    get:()=>({...cur}),\n    set(p){cur={...cur,...p};apply(cur)},                       // vista previa en vivo, sin recargar\n    usePreset(k){const p=PRESETS[k];if(p)this.set({preset:k,primary:p.primary,secondary:p.secondary,accent:p.accent,surface:p.surface})},\n    revert(){cur={...saved};apply(cur)},\n    hydrate(t){if(valid(t)){saved={...DEF,...t};cur={...saved};localStorage.setItem(\'tema\',JSON.stringify(saved));apply(cur)}},\n    async save(){const t={...cur};await api(\'/tema\',{method:\'PUT\',body:t});saved=t;localStorage.setItem(\'tema\',JSON.stringify(t))},\n    subscribe(f){subs.add(f);return()=>subs.delete(f)},\n    init(){let t=null;try{t=JSON.parse(localStorage.getItem(\'tema\'))}catch(e){}saved={...DEF,...(valid(t)?t:{})};cur={...saved};apply(cur)}}})();\nconst useStoreTheme=()=>({theme:StoreTheme.get(),setTheme:StoreTheme.set,applyPreset:k=>StoreTheme.usePreset(k),saveTheme:StoreTheme.save,resetTheme:StoreTheme.revert,subscribe:StoreTheme.subscribe});\nStoreTheme.init();\n\n/* ===== Estado y utilidades ===== */\nconst S={tab:\'inicio\',token:localStorage.getItem(\'t\'),nombre:localStorage.getItem(\'n\'),prods:[],cart:{},metodo:\'efectivo\',sheet:false,dias:7,reg:false,q:\'\',paga:\'\',busy:false,calcOpen:false};\nconst money=n=>\'S/ \'+(+n||0).toFixed(2);\nconst esc=s=>String(s??\'\').replace(/[&<>"\']/g,c=>({\'&\':\'&amp;\',\'<\':\'&lt;\',\'>\':\'&gt;\',\'"\':\'&quot;\',"\'":\'&#39;\'}[c]));\nfunction toast(m){const t=$(\'#toast\');t.textContent=m;t.classList.remove(\'hidden\');clearTimeout(toast.h);toast.h=setTimeout(()=>t.classList.add(\'hidden\'),2200)}\nasync function loadYo(){try{S.yo=await api(\'/yo\');const m=StoreTheme.PRESETS.mica;StoreTheme.hydrate(S.yo.tema||{preset:\'mica\',modo:\'claro\',primary:m.primary,secondary:m.secondary,accent:m.accent,surface:m.surface});banner()}catch(e){}}\nfunction banner(){\n  const y=S.yo,b=$(\'#banner\');if(!y||y.dias_plan>5){b.innerHTML=\'\';return}\n  const wa=y.whatsapp?`<a class="underline font-bold" href="https://wa.me/${y.whatsapp}?text=${encodeURIComponent(\'Hola, quiero activar mi plan de Mi Caja (\'+S.nombre+\')\')}">Escríbenos por WhatsApp</a>`:\'\';\n  b.innerHTML=`<div class="m-3 mb-0 rounded-2xl p-3 text-sm font-semibold" style="background:color-mix(in srgb,var(--brand-primary) 20%,var(--card));border:1px solid var(--line)">${y.dias_plan>0?(y.dias_plan==1?\'Te queda 1 día de prueba.\':\'Te quedan \'+y.dias_plan+\' días de prueba.\'):\'Tu plan terminó: puedes ver tus datos, pero no registrar ventas.\'} ${y.precio?esc(y.precio)+\'. \':\'\'}${wa}</div>`}\nasync function api(p,o={}){\n  const ac=new AbortController(),tm=setTimeout(()=>ac.abort(),25000);let r;\n  try{r=await fetch(\'/api\'+p,{method:o.method||\'GET\',signal:ac.signal,headers:{\'Content-Type\':\'application/json\',...(S.token?{Authorization:\'Bearer \'+S.token}:{})},body:o.body?JSON.stringify(o.body):undefined})}\n  catch(e){throw e.name===\'AbortError\'?new TypeError(\'Tiempo de espera agotado\'):e}finally{clearTimeout(tm)}\n  if(r.status===401&&S.token){logout();throw null}\n  const d=await r.json().catch(()=>({}));\n  if(!r.ok){const er=new Error(typeof d.detail===\'string\'?d.detail:\'Revisa los datos e intenta de nuevo\');er.status=r.status;throw er}\n  return d}\nfunction logout(){S.token=null;S.yo=null;localStorage.removeItem(\'t\');localStorage.removeItem(\'n\');go(\'inicio\')}\nasync function go(t){\n  if(S.tab===\'ajustes\'&&t!==\'ajustes\')StoreTheme.revert();\n  S.tab=t;S.sheet=false;S.calcOpen=false;$(\'#bar\').innerHTML=\'\';\n  if(!S.token){$(\'#nav\').innerHTML=\'\';$(\'#banner\').innerHTML=\'\';return authView()}\n  nav();if(!S.yo)loadYo();\n  if(t!==\'ajustes\')$(\'#app\').innerHTML=\'<div class="p-4"><div class="card mut">Cargando…</div></div>\';\n  try{await({inicio:vInicio,vender:vVender,productos:vProductos,reportes:vReportes,ajustes:vAjustes})[t]()}\n  catch(e){if(e&&S.tab===t)$(\'#app\').innerHTML=`<div class="p-4"><div class="card"><p class="font-semibold">No se pudo cargar</p><p class="mut text-sm mt-1">${e instanceof TypeError?\'Revisa tu conexión a internet.\':esc(e.message)}</p><button onclick="go(\'${t}\')" class="btn w-full mt-3">Reintentar</button></div></div>`}}\nfunction nav(){\n  const T=[[\'inicio\',\'🏠\',\'Inicio\'],[\'vender\',\'💰\',\'Vender\'],[\'productos\',\'📦\',\'Productos\'],[\'reportes\',\'📊\',\'Reportes\']];\n  $(\'#nav\').innerHTML=T.map(([k,i,l])=>`<button onclick="go(\'${k}\')" class="navb ${S.tab===k?\'on\':\'\'}"><div class="text-xl">${i}</div>${l}</button>`).join(\'\')}\n\n/* ===== Acceso ===== */\nfunction authView(){\n  const r=S.reg;\n  $(\'#app\').innerHTML=`<div class="p-6 pt-16"><div class="hero w-16 h-16 !p-0 !rounded-2xl grid place-items-center text-2xl font-extrabold"><span class="big">S/</span></div>\n  <h1 class="text-4xl font-extrabold mt-4">Mi Caja</h1>\n  <p class="mut mb-6 mt-1">Anota tus ventas en segundos y mira cuánto vendes cada día.</p>\n  ${r?\'<input id="f_n" class="inp" placeholder="Nombre de tu negocio">\':\'\'}\n  <input id="f_e" type="email" class="inp" placeholder="Correo">\n  <input id="f_p" type="password" class="inp" placeholder="Contraseña (6 o más caracteres)">\n  ${r?\'<label class="flex gap-2 text-sm mut mb-2"><input id="f_a" type="checkbox" class="mt-1"><span>Acepto los <a href="/terminos" target="_blank" class="underline">términos</a> y la <a href="/privacidad" target="_blank" class="underline">política de privacidad</a></span></label>\':\'\'}\n  <button onclick="auth()" class="btn w-full mt-1">${r?\'Crear mi cuenta\':\'Entrar\'}</button>\n  <button onclick="S.reg=!S.reg;authView()" class="w-full mt-4 text-sm font-semibold">${r?\'Ya tengo cuenta\':\'Crear una cuenta nueva\'}</button></div>`}\nasync function auth(){\n  try{const d=await api(S.reg?\'/registro\':\'/login\',{method:\'POST\',body:{nombre:$(\'#f_n\')?.value||\'\',email:$(\'#f_e\').value,password:$(\'#f_p\').value,acepto:!!$(\'#f_a\')?.checked}});\n  if(localStorage.getItem(\'uid\')!=String(d.id)){[\'q\',\'pr\',\'tema\'].forEach(k=>localStorage.removeItem(k));localStorage.setItem(\'uid\',d.id);StoreTheme.init()}\n  S.token=d.token;S.nombre=d.nombre;localStorage.setItem(\'t\',d.token);localStorage.setItem(\'n\',d.nombre);go(\'inicio\')}catch(e){if(e)toast(e.message)}}\n\n/* ===== Inicio ===== */\nfunction bars(serie){\n  const mx=Math.max(...serie.map(d=>d.total),0),w=serie.length<=7,n=serie.length-1;\n  return `<div class="flex items-end gap-1 h-28">${serie.map((d,i)=>`<div class="flex-1 rounded-t" style="background:${!d.total?\'var(--line)\':i===n?\'var(--brand-primary)\':\'var(--brand-primary-ink)\'};opacity:${i===n||!d.total?1:.8};height:${mx?Math.max(d.total/mx*100,d.total?5:2):2}%"></div>`).join(\'\')}</div>\n  ${w?`<div class="flex gap-1 mt-1 text-xs mut">${serie.map(d=>`<div class="flex-1 text-center">${\'DLMMJVS\'[new Date(d.fecha+\'T12:00\').getDay()]}</div>`).join(\'\')}</div>`:\'\'}`}\nfunction topList(t){\n  if(!t.length)return\'\';\n  return `<div class="card mt-3"><p class="font-bold mb-2">Lo que más vendes</p>${t.map(x=>`<div class="flex justify-between py-1.5" style="border-bottom:1px solid var(--line)"><span>${esc(x.nombre)} <span class="mut text-sm">x${x.cantidad}</span></span><b>${money(x.total)}</b></div>`).join(\'\')}</div>`}\nasync function vInicio(){\n  const r=await api(\'/resumen?dias=7\'),h=r.hoy,a=r.ayer,dif=a.total>0?Math.round((h.total-a.total)/a.total*100):null;\n  if(S.tab!==\'inicio\')return;\n  $(\'#app\').innerHTML=`<div class="p-4"><div class="flex justify-between items-center"><p class="mut">Hola, ${esc(S.nombre)}</p><button onclick="go(\'ajustes\')" class="chip" aria-label="Apariencia">🎨 Apariencia</button></div>\n  <div class="hero mt-3"><p style="opacity:.75">Vendiste hoy</p><p class="big text-5xl font-extrabold mt-1">${money(h.total)}</p>\n  <p class="text-sm mt-2" style="opacity:.85">${h.num} venta${h.num==1?\'\':\'s\'}${dif===null?\'\':` — ${dif>=0?\'subió\':\'bajó\'} ${Math.abs(dif)}% frente a ayer`}</p></div>\n  <div class="card mt-3"><p class="mut">Ingresos de los últimos 7 días</p><p class="text-3xl font-extrabold">${money(r.serie.reduce((x,d)=>x+d.total,0))}</p></div>\n  <div class="card mt-3"><p class="font-bold mb-3">Últimos 7 días</p>${bars(r.serie)}</div>\n  ${topList(r.top)}\n  <button onclick="go(\'vender\')" class="btn w-full mt-4 text-lg">Registrar una venta <span class="kbd">F2</span></button></div>`}\n\n/* ===== Vender (el buscador vive fuera de las zonas que se repintan: nunca pierde el foco) ===== */\nasync function vVender(){\n  try{S.prods=await api(\'/productos\');localStorage.setItem(\'pr\',JSON.stringify(S.prods))}\n  catch(e){if(e instanceof TypeError)S.prods=JSON.parse(localStorage.getItem(\'pr\')||\'[]\');else throw e}\n  if(S.tab===\'vender\')drawVender();sync()}\nconst cartTot=()=>Object.values(S.cart).reduce((s,c)=>s+Math.round(c.p.precio*100)*c.q,0)/100;\nfunction drawVender(){\n  if(S.calcOpen)return drawCalc();\n  if(!$(\'#vroot\')){\n    $(\'#app\').innerHTML=`<div id="vroot" class="p-4 pb-52"><h2 class="text-2xl font-extrabold mb-3">Nueva venta</h2>\n    ${Q().length?`<p class="text-sm font-semibold mb-2" style="color:var(--warn)">${Q().length} venta${Q().length==1?\'\':\'s\'} por sincronizar (sin internet)</p>`:\'\'}\n    <div class="relative"><input id="q" class="inp !mb-3" placeholder="Buscar producto…" autocomplete="off" oninput="S.q=this.value;paintGrid()" onkeydown="if(event.key===\'Enter\')qEnter()"><span class="kbd absolute right-3 top-3.5">F2</span></div>\n    <div id="grid" class="grid grid-cols-2 gap-3"></div>\n    <button onclick="libre()" class="card press w-full mt-4 text-center font-bold" style="border:2px dashed var(--brand-secondary);box-shadow:none">🧮 Calculadora: sumar montos</button></div>`;\n    if(matchMedia(\'(pointer:fine)\').matches)$(\'#q\').focus()}\n  paintGrid();paintBar()}\nfunction paintGrid(){\n  const q=S.q.trim().toLowerCase(),L=S.prods.filter(p=>!q||p.nombre.toLowerCase().includes(q));\n  $(\'#grid\').innerHTML=L.length?L.map(p=>{const c=S.cart[p.id];return `<button data-id="${p.id}" onclick="add(${p.id})" class="card press relative text-left" style="${c?\'border-color:var(--brand-primary)\':\'\'}"><p class="font-semibold leading-tight">${esc(p.nombre)}</p><p class="font-extrabold mt-2">${money(p.precio)}</p>${c?`<span class="qty">x${c.q}</span>`:\'\'}</button>`}).join(\'\')\n  :`<div class="card col-span-2"><p class="font-semibold">${S.prods.length?\'Sin resultados\':\'Aún no tienes productos\'}</p><p class="mut text-sm mt-1">${S.prods.length?\'Prueba con otra palabra.\':\'Créalos en Productos, o usa la calculadora.\'}</p></div>`}\nfunction paintBar(){\n  const b=$(\'#bar\'),it=Object.values(S.cart),cnt=it.reduce((s,c)=>s+c.q,0);\n  if(!cnt||S.calcOpen){b.innerHTML=\'\';return}\n  const M=[[\'efectivo\',\'Efectivo\'],[\'yape\',\'Yape / Plin\'],[\'tarjeta\',\'Tarjeta\']],t=cartTot();\n  b.innerHTML=`<div class="fixed inset-x-0 max-w-md mx-auto px-3 z-40" style="bottom:calc(4.3rem + env(safe-area-inset-bottom))"><div class="card" style="box-shadow:0 12px 32px rgba(0,0,0,.2);border:1.5px solid var(--brand-secondary)">\n  ${S.sheet?`<div class="mb-3">${it.map(c=>`<div class="flex items-center justify-between py-1"><span class="flex-1">${esc(c.p.nombre)}</span><button onclick="chg(${c.p.id},-1)" class="kb !text-base w-9 h-9 !rounded-full">−</button><b class="w-8 text-center">${c.q}</b><button onclick="chg(${c.p.id},1)" class="kb !text-base w-9 h-9 !rounded-full">+</button></div>`).join(\'\')}\n  <div class="flex gap-2 mt-3">${M.map(([k,l])=>`<button onclick="S.metodo=\'${k}\';paintBar()" class="chip flex-1 justify-center ${S.metodo===k?\'on\':\'\'}">${l}</button>`).join(\'\')}</div>\n  ${S.metodo===\'efectivo\'?`<div class="flex gap-1 mt-3 overflow-x-auto">${[[\'Exacto\',t],[\'10\',10],[\'20\',20],[\'50\',50],[\'100\',100]].map(([l,v])=>`<button onclick="S.paga=\'${v}\';paintBar()" class="chip">${l===\'Exacto\'?\'Exacto\':\'S/ \'+l}</button>`).join(\'\')}</div>\n  <input id="paga" class="inp !mt-2 !mb-1" inputmode="decimal" placeholder="Paga con (S/)" value="${esc(S.paga)}" oninput="S.paga=this.value;vuelto()"><p id="vuelto" class="text-sm font-semibold" style="min-height:1.25rem"></p>`:\'\'}</div>`:\'\'}\n  <div class="flex items-center gap-3"><button onclick="S.sheet=!S.sheet;paintBar()" class="flex-1 text-left"><p class="text-xs mut">${cnt} producto${cnt==1?\'\':\'s\'} · ${S.sheet?\'ocultar\':\'ver detalle\'}</p><p class="text-2xl font-extrabold ${S.bump?\'pop\':\'\'}">${money(t)}</p></button>\n  <button onclick="cobrar()" class="btn px-7 text-lg" ${S.busy?\'disabled\':\'\'}>${S.busy?\'Guardando…\':\'Cobrar<span class="kbd">F12</span>\'}</button></div></div></div>`;\n  S.bump=0;if(S.sheet)vuelto()}\nfunction vuelto(){\n  const el=$(\'#vuelto\');if(!el)return;const t=Math.round(cartTot()*100),p=Math.round((parseFloat(String(S.paga).replace(\',\',\'.\'))||0)*100);\n  el.innerHTML=p>=t&&p>0?`Vuelto: <span style="color:var(--brand-primary-ink);font-size:1.25rem">${money((p-t)/100)}</span>`:p>0?`<span style="color:var(--danger)">Faltan ${money((t-p)/100)}</span>`:\'\'}\nfunction add(id){\n  const c=S.cart[id]||(S.cart[id]={p:S.prods.find(x=>x.id==id),q:0});c.q++;S.bump=1;navigator.vibrate?.(12);\n  paintGrid();paintBar();$(`[data-id="${id}"]`)?.classList.add(\'pop\')}\nfunction chg(id,d){S.cart[id].q+=d;if(S.cart[id].q<=0)delete S.cart[id];if(!Object.keys(S.cart).length)S.sheet=false;paintGrid();paintBar()}\nfunction qEnter(){\n  const q=S.q.trim().toLowerCase(),L=S.prods.filter(p=>p.nombre.toLowerCase().includes(q));\n  if(!q)return;if(L.length===1){add(L[0].id);S.q=\'\';$(\'#q\').value=\'\';paintGrid()}else toast(L.length?\'Hay varios resultados, toca el producto\':\'No se encontró el producto\')}\nconst Q=()=>JSON.parse(localStorage.getItem(\'q\')||\'[]\'),setQ=q=>localStorage.setItem(\'q\',JSON.stringify(q));\nasync function postVenta(body){\n  body.fecha=new Date().toISOString();body.cid=crypto.randomUUID?crypto.randomUUID():Date.now()+\'-\'+Math.random().toString(36).slice(2);\n  try{await api(\'/ventas\',{method:\'POST\',body});toast(\'Venta registrada\')}\n  catch(e){if(e instanceof TypeError){setQ([...Q(),body]);toast(\'Sin internet: venta guardada en tu celular\')}else throw e}\n  navigator.vibrate?.(60)}\nasync function sync(){\n  if(S.syncing||!S.token)return;const q=Q();if(!q.length)return;S.syncing=1;const rest=[];\n  try{\n    for(const b of q){try{await api(\'/ventas\',{method:\'POST\',body:b})}catch(e){if(!(e&&(e.status===400||e.status===422)))rest.push(b)}}\n    const sent=new Set(q.map(b=>b.cid)),extra=Q().filter(b=>!sent.has(b.cid));   // conserva lo encolado mientras sincronizaba\n    setQ([...rest,...extra]);if(rest.length<q.length)toast(\'Ventas sincronizadas\')}\n  finally{S.syncing=0}}\naddEventListener(\'online\',sync);\nasync function cobrar(){\n  if(S.busy||!Object.keys(S.cart).length)return;S.busy=true;paintBar();   // bloquea el doble envío\n  try{await postVenta({items:Object.values(S.cart).map(c=>({producto_id:c.p.id,cantidad:c.q})),metodo:S.metodo});S.cart={};S.sheet=false;S.paga=\'\';S.q=\'\'}\n  catch(e){if(e)toast(e.message)}\n  finally{S.busy=false;if($(\'#grid\')){if($(\'#q\')){$(\'#q\').value=\'\';if(matchMedia(\'(pointer:fine)\').matches)$(\'#q\').focus()}paintGrid();paintBar()}}}\n\n/* ===== Calculadora de montos ===== */\nconst C={tape:[],cur:\'\'};\nfunction libre(){S.calcOpen=true;drawCalc()}\nfunction ctot(){return(C.tape.reduce((a,x)=>a+Math.round(x*100),0)+Math.round((parseFloat(C.cur)||0)*100))/100}\nfunction cp(k){\n  if(k===\'.\'){if(C.cur.includes(\'.\'))return;C.cur=(C.cur||\'0\')+\'.\'}\n  else{const d=C.cur.split(\'.\')[1];if(d!==undefined&&d.length>=2)return;if(C.cur.replace(\'.\',\'\').length>=8)return;C.cur=(C.cur===\'0\'?\'\':C.cur)+k}\n  navigator.vibrate?.(8);drawCalc()}\nfunction cmas(){const v=parseFloat(C.cur);if(v>0)C.tape.push(v);C.cur=\'\';drawCalc()}\nfunction cback(){if(C.cur)C.cur=C.cur.slice(0,-1);else C.tape.pop();drawCalc()}\nfunction cclear(){C.tape=[];C.cur=\'\';drawCalc()}\nasync function ccobrar(){\n  if(S.busy)return;const v=parseFloat(C.cur);if(v>0)C.tape.push(v);C.cur=\'\';\n  const t=ctot();if(!(t>0)){drawCalc();return}\n  S.busy=true;drawCalc();\n  try{await postVenta({monto:t,metodo:S.metodo});C.tape=[]}catch(e){if(e)toast(e.message)}\n  finally{S.busy=false;drawCalc()}}\nfunction drawCalc(){\n  $(\'#bar\').innerHTML=\'\';\n  const t=ctot(),M=[[\'efectivo\',\'Efectivo\'],[\'yape\',\'Yape / Plin\'],[\'tarjeta\',\'Tarjeta\']],K=k=>`<button onclick="cp(\'${k}\')" class="kb">${k}</button>`;\n  $(\'#app\').innerHTML=`<div class="p-4"><div class="flex justify-between items-center mb-2"><button onclick="S.calcOpen=false;drawVender()" class="text-sm font-bold">← Volver</button><button onclick="cclear()" class="text-sm mut">Limpiar</button></div>\n  <div class="hero"><div class="flex flex-wrap gap-x-3 text-sm" style="opacity:.8;max-height:3.6rem;overflow:auto;min-height:1.4rem">${C.tape.map(x=>\'+ \'+money(x)).join(\'\')||\'Escribe un monto y toca +\'}</div>\n  <div class="text-right text-2xl font-bold mt-2" style="min-height:2rem">${C.cur?\'S/ \'+C.cur:\'\'}</div>\n  <div class="big text-right text-4xl font-extrabold">${money(t)}</div></div>\n  <div class="flex gap-2 mt-3">${M.map(([k,l])=>`<button onclick="S.metodo=\'${k}\';drawCalc()" class="chip flex-1 justify-center ${S.metodo===k?\'on\':\'\'}">${l}</button>`).join(\'\')}</div>\n  <div class="grid grid-cols-4 gap-2 mt-3" style="grid-auto-rows:3.6rem">${[\'7\',\'8\',\'9\'].map(K).join(\'\')}<button onclick="cback()" class="kb">⌫</button>${[\'4\',\'5\',\'6\'].map(K).join(\'\')}<button onclick="cmas()" class="kb kp">+</button>${[\'1\',\'2\',\'3\'].map(K).join(\'\')}<button onclick="ccobrar()" class="btn" style="grid-row:span 2" ${S.busy?\'disabled\':\'\'}>Cobrar<span class="kbd">↵</span></button><button onclick="cp(\'0\')" class="kb" style="grid-column:span 2">0</button>${K(\'.\')}</div></div>`}\n\n/* ===== Productos ===== */\nasync function vProductos(){S.prods=await api(\'/productos\');if(S.tab===\'productos\')drawProd()}\nfunction drawProd(){\n  $(\'#app\').innerHTML=`<div class="p-4"><div class="flex justify-between items-center mb-3"><h2 class="text-2xl font-extrabold">Productos</h2><button onclick="editP()" class="btn !py-2 !px-4">Agregar</button></div>\n  ${S.prods.map(p=>`<button onclick="editP(${p.id})" class="card press w-full mb-2 flex justify-between items-center text-left !py-3"><p class="font-semibold">${esc(p.nombre)}</p><b>${money(p.precio)}</b></button>`).join(\'\')||\'<div class="card"><p class="font-semibold">Aún no hay productos</p><p class="mut text-sm mt-1">Toca Agregar y escribe el nombre y el precio.</p></div>\'}</div>`}\nfunction editP(id){\n  const p=S.prods.find(x=>x.id==id)||{},m=document.createElement(\'div\');\n  m.id=\'modal\';m.className=\'fixed inset-0 z-50 flex items-end\';m.style.background=\'rgba(0,0,0,.45)\';\n  m.innerHTML=`<div class="up w-full max-w-md mx-auto rounded-t-3xl p-5" style="background:var(--card);padding-bottom:calc(1.25rem + env(safe-area-inset-bottom))"><h3 class="font-extrabold text-xl mb-3">${id?\'Editar producto\':\'Nuevo producto\'}</h3>\n  <input id="p_n" class="inp" placeholder="Nombre" value="${esc(p.nombre)}">\n  <input id="p_p" class="inp" type="number" inputmode="decimal" step="0.01" placeholder="Precio de venta (S/)" value="${p.precio??\'\'}" onkeydown="if(event.key===\'Enter\')saveP(${id||0})">\n  <button onclick="saveP(${id||0})" class="btn w-full">Guardar</button>\n  ${id?`<button onclick="delP(${id})" class="w-full mt-3 text-sm font-semibold" style="color:var(--danger)">Eliminar producto</button>`:\'\'}\n  <button onclick="$(\'#modal\').remove()" class="w-full mt-2 text-sm mut">Cancelar</button></div>`;\n  document.body.appendChild(m);setTimeout(()=>$(\'#p_n\')?.focus(),60)}\nasync function saveP(id){\n  const pr=parseFloat($(\'#p_p\').value);if(!$(\'#p_n\').value.trim()||!(pr>=0)){toast(\'Escribe el nombre y un precio válido\');return}\n  if(S.busy)return;S.busy=true;\n  try{await api(id?\'/productos/\'+id:\'/productos\',{method:id?\'PUT\':\'POST\',body:{nombre:$(\'#p_n\').value,precio:pr,costo:null}});\n  $(\'#modal\').remove();toast(\'Producto guardado\');vProductos()}catch(e){if(e)toast(e.message)}finally{S.busy=false}}\nasync function delP(id){if(!confirm(\'¿Eliminar este producto? Tus ventas anteriores no cambian.\'))return;\n  try{await api(\'/productos/\'+id,{method:\'DELETE\'});$(\'#modal\').remove();vProductos()}catch(e){if(e)toast(e.message)}}\n\n/* ===== Reportes ===== */\nasync function vReportes(){\n  const[r,v]=await Promise.all([api(\'/resumen?dias=\'+S.dias),api(\'/ventas\')]);\n  if(S.tab!==\'reportes\')return;\n  const T=r.serie.reduce((a,d)=>({t:a.t+d.total,n:a.n+d.num}),{t:0,n:0});\n  $(\'#app\').innerHTML=`<div class="p-4"><div class="flex justify-between items-center mb-3"><h2 class="text-2xl font-extrabold">Reportes</h2>\n  <div class="flex gap-1">${[7,30].map(d=>`<button onclick="S.dias=${d};vReportes()" class="chip ${S.dias===d?\'on\':\'\'}">${d} días</button>`).join(\'\')}</div></div>\n  <div class="grid grid-cols-2 gap-3"><div class="hero !p-4"><p class="text-sm" style="opacity:.75">Vendiste</p><p class="big text-2xl font-extrabold">${money(T.t)}</p><p class="text-xs mt-1" style="opacity:.75">${T.n} ventas</p></div>\n  <div class="card"><p class="text-sm mut">Promedio por día</p><p class="text-2xl font-extrabold">${money(T.t/S.dias)}</p></div></div>\n  <div class="card mt-3">${bars(r.serie)}</div>${topList(r.top)}\n  <div class="card mt-3"><p class="font-bold mb-2">Últimas ventas</p>${v.map(x=>`<div class="flex items-center justify-between py-2" style="border-bottom:1px solid var(--line)"><div class="min-w-0"><p class="font-semibold">${money(x.total)} <span class="mut text-xs font-normal">${x.fecha.slice(8)}/${x.fecha.slice(5,7)} ${x.hora} · ${esc(x.metodo)}</span></p><p class="text-xs mut truncate">${esc(x.detalle)}</p></div><button onclick="anular(${x.id})" class="text-xs font-bold ml-2" style="color:var(--danger)">Anular</button></div>`).join(\'\')||\'<p class="mut text-sm">Todavía no registraste ventas.</p>\'}</div>\n  <button onclick="exportar()" class="w-full mt-4 text-sm font-semibold">Descargar mis ventas (Excel/CSV)</button>\n  <button onclick="logout()" class="w-full mt-3 text-sm mut">Cerrar sesión</button>\n  <button onclick="borrarCuenta()" class="w-full mt-3 text-xs" style="color:var(--danger)">Eliminar mi cuenta y mis datos</button></div>`}\nasync function exportar(){\n  try{const r=await fetch(\'/api/exportar\',{headers:{Authorization:\'Bearer \'+S.token}});if(!r.ok)throw new Error(\'No se pudo exportar\');\n  const a=document.createElement(\'a\');a.href=URL.createObjectURL(await r.blob());a.download=\'mis-ventas.csv\';a.click()}catch(e){toast(e instanceof TypeError?\'Sin conexión\':e.message)}}\nasync function borrarCuenta(){\n  if(!confirm(\'Se borrarán tu cuenta y TODAS tus ventas. Esto no se puede deshacer.\')||prompt(\'Escribe BORRAR para confirmar\')!==\'BORRAR\')return;\n  try{await api(\'/cuenta\',{method:\'DELETE\'});[\'q\',\'pr\',\'tema\',\'uid\'].forEach(k=>localStorage.removeItem(k));logout()}catch(e){if(e)toast(e.message)}}\nasync function anular(id){if(!confirm(\'¿Anular esta venta?\'))return;try{await api(\'/ventas/\'+id,{method:\'DELETE\'});toast(\'Venta anulada\');vReportes()}catch(e){if(e)toast(e.message)}}\n\n/* ===== Apariencia de la tienda (whitelabel) ===== */\nfunction info(){\n  const t=StoreTheme.get(),el=$(\'#info\');if(!el)return;\n  el.textContent=`Texto sobre el color principal: ${onColor(t.primary)===\'#FFFFFF\'?\'blanco\':\'negro\'} (contraste ${ratio(t.primary,onColor(t.primary)).toFixed(1)}:1, se elige solo).`}\nfunction vAjustes(){\n  const t=StoreTheme.get(),P=StoreTheme.PRESETS;\n  const col=(k,l)=>`<label class="flex items-center justify-between py-2"><span>${l}</span><input type="color" value="${t[k]}" oninput="StoreTheme.set({${k}:this.value,preset:\'custom\'});info()" class="w-12 h-9 rounded-lg border-0 bg-transparent"></label>`;\n  $(\'#app\').innerHTML=`<div class="p-4"><div class="flex justify-between items-center mb-3"><h2 class="text-2xl font-extrabold">Apariencia</h2><button onclick="go(\'inicio\')" class="text-sm font-bold">Cerrar</button></div>\n  <div class="card"><p class="font-bold mb-2">Estilos listos</p><div class="flex flex-wrap gap-2">${Object.entries(P).map(([k,p])=>`<button onclick="StoreTheme.usePreset(\'${k}\');vAjustes()" class="chip ${t.preset===k?\'on\':\'\'}"><i style="background:${p.primary}"></i>${p.nombre}</button>`).join(\'\')}</div></div>\n  <div class="card mt-3"><p class="font-bold">Colores de tu negocio</p>${col(\'primary\',\'Color principal (botones)\')}${col(\'secondary\',\'Color destacado (tarjetas)\')}${col(\'accent\',\'Color de acento (cifras)\')}${col(\'surface\',\'Fondo de la app\')}<p id="info" class="text-xs mut mt-1"></p></div>\n  <div class="card mt-3"><p class="font-bold mb-2">Modo</p><div class="flex gap-2">${[[\'claro\',\'Claro\'],[\'oscuro\',\'Oscuro\'],[\'auto\',\'Automático\']].map(([k,l])=>`<button onclick="StoreTheme.set({modo:\'${k}\'});vAjustes()" class="chip flex-1 justify-center ${t.modo===k?\'on\':\'\'}">${l}</button>`).join(\'\')}</div></div>\n  <div class="hero mt-3"><p style="opacity:.75">Vista previa</p><p class="big text-4xl font-extrabold">S/ 245.50</p><button class="btn mt-3 w-full">Botón principal</button></div>\n  <button onclick="guardarTema()" class="btn w-full mt-4">Guardar apariencia</button>\n  <button onclick="StoreTheme.revert();vAjustes()" class="w-full mt-2 text-sm mut">Descartar cambios</button></div>`;info()}\nasync function guardarTema(){try{await StoreTheme.save();toast(\'Apariencia guardada\');go(\'inicio\')}catch(e){if(e)toast(e.message)}}\n\n/* ===== Atajos de teclado: F2 buscar · F12 cobrar · calculadora con teclado numérico ===== */\naddEventListener(\'keydown\',e=>{\n  if(!S.token||$(\'#modal\'))return;\n  const typing=e.target.tagName===\'INPUT\'&&e.target.type!==\'checkbox\'&&e.target.type!==\'color\';\n  if(e.key===\'F2\'){e.preventDefault();if(S.tab===\'vender\'&&!S.calcOpen&&$(\'#q\'))$(\'#q\').focus();else go(\'vender\').then(()=>$(\'#q\')?.focus());return}\n  if(e.key===\'F12\'){e.preventDefault();S.calcOpen?ccobrar():cobrar();return}\n  if(S.calcOpen&&!typing){\n    if(/^[0-9]$/.test(e.key))cp(e.key);else if(e.key===\'.\'||e.key===\',\')cp(\'.\');else if(e.key===\'+\')cmas();\n    else if(e.key===\'Enter\')ccobrar();else if(e.key===\'Backspace\')cback();else if(e.key===\'Escape\'){S.calcOpen=false;drawVender()}}});\n\nif(\'serviceWorker\' in navigator)navigator.serviceWorker.register(\'/sw.js\');\ngo(\'inicio\');\n</script></body></html>\n', 'legal.html': '<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Mi Caja — Términos y privacidad</title>\n<style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:0 auto;padding:1.5rem;line-height:1.6;color:#1B1F3B;background:#F5F3EE}h1,h2{line-height:1.2}</style></head><body>\n<h1 id="terminos">Términos de uso</h1>\n<p>Mi Caja es una herramienta para anotar ventas y ver cuánto dinero ingresas por tus ventas. El servicio lo presta <b>Antonio Lecaros Carbajal</b>, contacto: <b>antonio453689@gmail.com</b>.</p>\n<ul><li><b>Prueba y plan:</b> al crear tu cuenta tienes 14 días de prueba. Después, para seguir registrando ventas, debes activar el plan mensual. Si no lo activas, podrás seguir viendo tus datos, pero no registrar nuevas ventas.</li>\n<li><b>Qué no es:</b> Mi Caja no emite boletas ni facturas electrónicas y no reemplaza a un contador ni tus obligaciones ante la SUNAT. Las cifras dependen de lo que tú registras.</li>\n<li><b>Tu cuenta:</b> eres responsable de tu contraseña y de los datos que ingresas.</li>\n<li><b>Disponibilidad:</b> hacemos lo posible por mantener el servicio activo, pero no garantizamos que funcione sin interrupciones. Te recomendamos exportar o anotar tus cierres importantes.</li>\n<li><b>Cancelación:</b> puedes dejar de usar el servicio cuando quieras y pedir que eliminemos tu cuenta escribiendo al correo de contacto.</li>\n<li><b>Cambios:</b> podemos actualizar estos términos y avisaremos dentro de la app.</li></ul>\n<h1 id="privacidad">Política de privacidad</h1>\n<p>Conforme a la Ley N.° 29733, Ley de Protección de Datos Personales (Perú):</p>\n<ul><li><b>Qué guardamos:</b> nombre de tu negocio, correo, contraseña (cifrada), tus productos, precios y ventas.</li>\n<li><b>Para qué:</b> solo para que el servicio funcione y mostrarte tus reportes. No vendemos ni compartimos tus datos con terceros, salvo el proveedor de alojamiento necesario para operar la app.</li>\n<li><b>Quién ve tus ventas:</b> solo tú. Cada negocio ve únicamente su propia información.</li>\n<li><b>Tus derechos:</b> puedes pedir acceso, corrección o eliminación de tus datos escribiendo a <b>antonio453689@gmail.com</b>.</li>\n<li><b>Conservación:</b> guardamos tus datos mientras tengas cuenta y los eliminamos cuando lo solicites.</li></ul>\n<p><small>Última actualización: diciembre de 2026.</small></p></body></html>\n', 'manifest.json': '{"name":"Mi Caja","short_name":"Mi Caja","start_url":"/","display":"standalone","background_color":"#F5F3EE","theme_color":"#1B1F3B","icons":[{"src":"/static/icon.svg","sizes":"any","type":"image/svg+xml","purpose":"any maskable"}]}\n', 'sw.js': "const C='micaja-v2';\nself.addEventListener('install',e=>{e.waitUntil(caches.open(C).then(c=>c.addAll(['/','/manifest.json'])));self.skipWaiting()});\nself.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x))))));\nself.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.pathname.startsWith('/api'))return;\ne.respondWith(fetch(e.request).then(r=>{if(r.ok){const cp=r.clone();caches.open(C).then(c=>c.put(e.request,cp))}return r}).catch(()=>caches.match(e.request)))});\n", 'icon.svg': '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" fill="#1B1F3B"/><text x="256" y="350" font-size="290" font-weight="800" font-family="sans-serif" text-anchor="middle" fill="#F2A900">S/</text></svg>\n'}


def _a(nombre, tipo):
    return Response(ARCHIVOS[nombre], media_type=tipo)


@app.get("/terminos")
@app.get("/privacidad")
def legal():
    return _a("legal.html", "text/html; charset=utf-8")


@app.get("/")
def index():
    return _a("index.html", "text/html; charset=utf-8")


@app.get("/manifest.json")
def manifest():
    return _a("manifest.json", "application/manifest+json")


@app.get("/sw.js")
def sw():
    return _a("sw.js", "application/javascript")


@app.get("/static/icon.svg")
def icono():
    return _a("icon.svg", "image/svg+xml")
