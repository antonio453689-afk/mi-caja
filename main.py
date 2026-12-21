import os, hmac, hashlib, secrets, time, datetime as dt
from zoneinfo import ZoneInfo
from typing import Optional, List
import jwt
from fastapi import FastAPI, Depends, HTTPException, Header, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Boolean, ForeignKey, inspect, text
from sqlalchemy.orm import sessionmaker, declarative_base, relationship, Session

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


migrar()
app = FastAPI(title="Mi Caja", docs_url=None, redoc_url=None, openapi_url=None)


def db():
    s = SL()
    try:
        yield s
    finally:
        s.close()


def hp(p, salt=None):
    salt = salt or secrets.token_hex(8)
    h = hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 100_000).hex()
    return f"{salt}${h}"


def vp(p, stored):
    return hmac.compare_digest(hp(p, stored.split("$")[0]), stored)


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
    return r


_hits = {}


def limite(request: Request, clave, maximo, seg):
    ip = (request.headers.get("x-forwarded-for") or (request.client.host if request.client else "?")).split(",")[0].strip()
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
    nombre: str
    email: str
    password: str
    acepto: bool = False


class Login(BaseModel):
    email: str
    password: str


class ProdIn(BaseModel):
    nombre: str
    precio: float
    costo: Optional[float] = None


class ItemIn(BaseModel):
    producto_id: int
    cantidad: int = 1


class VentaIn(BaseModel):
    items: List[ItemIn] = []
    monto: Optional[float] = None
    metodo: str = "efectivo"
    fecha: Optional[str] = None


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
    s.add(n); s.commit()
    return {"token": token(n), "nombre": n.nombre}


@app.post("/api/login")
def login(d: Login, request: Request, s: Session = Depends(db)):
    limite(request, "login", 10, 600)
    n = s.query(Negocio).filter_by(email=d.email.strip().lower()).first()
    if not n or not vp(d.password, n.pw):
        raise HTTPException(400, "Correo o contraseña incorrectos")
    return {"token": token(n), "nombre": n.nombre}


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
    v = Venta(negocio_id=n.id, metodo=d.metodo, total=0, ganancia=0, sin_costo=0)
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
    s.add(v); s.commit()
    return {"id": v.id, "total": v.total, "ganancia": v.ganancia}


def local_dt(f):
    return f.replace(tzinfo=UTC).astimezone(TZ)


def utc_range(d0, d1):
    a = dt.datetime.combine(d0, dt.time.min, TZ).astimezone(UTC).replace(tzinfo=None)
    b = dt.datetime.combine(d1 + dt.timedelta(days=1), dt.time.min, TZ).astimezone(UTC).replace(tzinfo=None)
    return a, b


@app.get("/api/ventas")
def ventas(n=Depends(me), s: Session = Depends(db)):
    q = (s.query(Venta).filter_by(negocio_id=n.id, anulada=False)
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
    return {"nombre": n.nombre, "dias_plan": dias, "whatsapp": os.getenv("WHATSAPP", ""), "precio": os.getenv("PLAN_TEXTO", "")}


@app.get("/health")
def health():
    return {"ok": True}


def admin(x_admin_key: str = Header(None)):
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


@app.get("/terminos")
@app.get("/privacidad")
def legal():
    return FileResponse(os.path.join(BASE, "static/legal.html"))


@app.get("/")
def index():
    return FileResponse(os.path.join(BASE, "static/index.html"))


@app.get("/manifest.json")
def manifest():
    return FileResponse(os.path.join(BASE, "static/manifest.json"))


@app.get("/sw.js")
def sw():
    return FileResponse(os.path.join(BASE, "static/sw.js"), media_type="application/javascript")


app.mount("/static", StaticFiles(directory=os.path.join(BASE, "static")), name="static")
