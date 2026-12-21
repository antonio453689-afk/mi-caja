import os, hmac, hashlib, secrets, time, datetime as dt
from zoneinfo import ZoneInfo
from typing import Optional, List
import jwt
from fastapi import FastAPI, Depends, HTTPException, Header, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import Response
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


# Archivos de la app incluidos dentro de main.py (así no dependes de la carpeta static)
ARCHIVOS = {'index.html': '<!doctype html>\n<html lang="es"><head><meta charset="utf-8">\n<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">\n<meta name="theme-color" content="#1B1F3B"><link rel="manifest" href="/manifest.json">\n<link rel="icon" href="/static/icon.svg"><title>Mi Caja</title>\n<link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@400;600;800&display=swap" rel="stylesheet">\n<script src="https://cdn.tailwindcss.com"></script>\n<style>\nbody{font-family:\'Bricolage Grotesque\',system-ui,sans-serif;background:#F5F3EE;color:#1B1F3B;-webkit-tap-highlight-color:transparent}\n.btn{background:#F2A900;color:#1B1F3B;font-weight:800;border-radius:1rem;padding:.9rem 1.2rem;text-align:center}\n.btn:active{transform:scale(.97)}\n.inp{width:100%;background:#fff;border:2px solid #E3DFD5;border-radius:1rem;padding:.85rem 1rem;margin-bottom:.6rem;font-size:1rem}\n.inp:focus{outline:none;border-color:#1B1F3B}\n.ink{background:#1B1F3B;color:#fff}.gan{color:#0F8A5F}.mut{color:#6B6F85}\n.card{background:#fff;border-radius:1.25rem;padding:1.1rem}\n.kb{background:#fff;border-radius:1rem;font-size:1.4rem;font-weight:800}.kb:active{background:#E3DFD5}.kp{background:#1B1F3B;color:#F2A900}\nbutton:focus-visible{outline:3px solid #F2A900;outline-offset:2px}\n</style></head>\n<body>\n<div id="banner" class="max-w-md mx-auto"></div>\n<div id="app" class="max-w-md mx-auto min-h-screen pb-24"></div>\n<nav id="nav" class="fixed bottom-0 inset-x-0 max-w-md mx-auto bg-white border-t flex" style="padding-bottom:env(safe-area-inset-bottom)"></nav>\n<div id="toast" class="fixed top-4 inset-x-0 mx-auto w-max max-w-[90%] ink rounded-full px-5 py-2 text-sm font-semibold z-[60] hidden"></div>\n<script>\nconst $=s=>document.querySelector(s);\nconst S={tab:\'inicio\',token:localStorage.getItem(\'t\'),nombre:localStorage.getItem(\'n\'),prods:[],cart:{},metodo:\'efectivo\',sheet:false,dias:7,reg:false};\nconst money=n=>\'S/ \'+(+n||0).toFixed(2);\nconst esc=s=>String(s??\'\').replace(/[&<>"\']/g,c=>({\'&\':\'&amp;\',\'<\':\'&lt;\',\'>\':\'&gt;\',\'"\':\'&quot;\',"\'":\'&#39;\'}[c]));\nfunction toast(m){const t=$(\'#toast\');t.textContent=m;t.classList.remove(\'hidden\');clearTimeout(toast.h);toast.h=setTimeout(()=>t.classList.add(\'hidden\'),2200)}\nasync function loadYo(){try{S.yo=await api(\'/yo\');banner()}catch(e){}}\nfunction banner(){\n  const y=S.yo,b=$(\'#banner\');if(!y||y.dias_plan>5){b.innerHTML=\'\';return}\n  const wa=y.whatsapp?`<a class="underline font-bold" href="https://wa.me/${y.whatsapp}?text=${encodeURIComponent(\'Hola, quiero activar mi plan de Mi Caja (\'+S.nombre+\')\')}">Escríbenos por WhatsApp</a>`:\'\';\n  b.innerHTML=`<div class="m-3 mb-0 rounded-2xl p-3 text-sm font-semibold" style="background:#FFF1CC">${y.dias_plan>0?(y.dias_plan==1?\'Te queda 1 día de prueba.\':\'Te quedan \'+y.dias_plan+\' días de prueba.\'):\'Tu plan terminó: puedes ver tus datos, pero no registrar ventas.\'} ${y.precio?esc(y.precio)+\'. \':\'\'}${wa}</div>`}\nasync function api(p,o={}){\n  const r=await fetch(\'/api\'+p,{method:o.method||\'GET\',headers:{\'Content-Type\':\'application/json\',...(S.token?{Authorization:\'Bearer \'+S.token}:{})},body:o.body?JSON.stringify(o.body):undefined});\n  if(r.status===401&&S.token){logout();throw null}\n  const d=await r.json().catch(()=>({}));\n  if(!r.ok)throw new Error(typeof d.detail===\'string\'?d.detail:\'Revisa los datos e intenta de nuevo\');\n  return d}\nfunction logout(){S.token=null;S.yo=null;localStorage.removeItem(\'t\');localStorage.removeItem(\'n\');go(\'inicio\')}\nasync function go(t){\n  S.tab=t;S.sheet=false;S.calcOpen=false;\n  if(!S.token){$(\'#nav\').innerHTML=\'\';$(\'#banner\').innerHTML=\'\';return authView()}\n  nav();if(!S.yo)loadYo();\n  try{await({inicio:vInicio,vender:vVender,productos:vProductos,reportes:vReportes})[t]()}catch(e){if(e)toast(e.message)}}\nfunction nav(){\n  const T=[[\'inicio\',\'🏠\',\'Inicio\'],[\'vender\',\'💰\',\'Vender\'],[\'productos\',\'📦\',\'Productos\'],[\'reportes\',\'📊\',\'Reportes\']];\n  $(\'#nav\').innerHTML=T.map(([k,i,l])=>`<button onclick="go(\'${k}\')" class="flex-1 py-2 text-xs ${S.tab===k?\'font-extrabold\':\'mut\'}"><div class="text-xl">${i}</div>${l}</button>`).join(\'\')}\n\n/* ---------- acceso ---------- */\nfunction authView(){\n  const r=S.reg;\n  $(\'#app\').innerHTML=`<div class="p-6 pt-16"><div class="ink w-16 h-16 rounded-2xl grid place-items-center text-2xl font-extrabold" style="color:#F2A900">S/</div>\n  <h1 class="text-4xl font-extrabold mt-4">Mi Caja</h1>\n  <p class="mut mb-6 mt-1">Anota tus ventas en segundos y mira cuánto ganas cada día.</p>\n  ${r?\'<input id="f_n" class="inp" placeholder="Nombre de tu negocio">\':\'\'}\n  <input id="f_e" type="email" class="inp" placeholder="Correo">\n  <input id="f_p" type="password" class="inp" placeholder="Contraseña (6 o más caracteres)">\n  ${r?\'<label class="flex gap-2 text-sm mut mb-2"><input id="f_a" type="checkbox" class="mt-1"><span>Acepto los <a href="/terminos" target="_blank" class="underline">términos</a> y la <a href="/privacidad" target="_blank" class="underline">política de privacidad</a></span></label>\':\'\'}\n  <button onclick="auth()" class="btn w-full mt-1">${r?\'Crear mi cuenta\':\'Entrar\'}</button>\n  <button onclick="S.reg=!S.reg;authView()" class="w-full mt-4 text-sm font-semibold">${r?\'Ya tengo cuenta\':\'Crear una cuenta nueva\'}</button></div>`}\nasync function auth(){\n  try{const d=await api(S.reg?\'/registro\':\'/login\',{method:\'POST\',body:{nombre:$(\'#f_n\')?.value||\'\',email:$(\'#f_e\').value,password:$(\'#f_p\').value,acepto:!!$(\'#f_a\')?.checked}});\n  S.token=d.token;S.nombre=d.nombre;localStorage.setItem(\'t\',d.token);localStorage.setItem(\'n\',d.nombre);go(\'inicio\')}catch(e){if(e)toast(e.message)}}\n\n/* ---------- inicio ---------- */\nfunction bars(serie){\n  const mx=Math.max(...serie.map(d=>d.total),0),w=serie.length<=7;\n  return `<div class="flex items-end gap-1 h-28">${serie.map(d=>`<div class="flex-1 rounded-t" style="background:${d.total?\'#1B1F3B\':\'#E3DFD5\'};height:${mx?Math.max(d.total/mx*100,d.total?5:2):2}%"></div>`).join(\'\')}</div>\n  ${w?`<div class="flex gap-1 mt-1 text-xs mut">${serie.map(d=>`<div class="flex-1 text-center">${\'DLMMJVS\'[new Date(d.fecha+\'T12:00\').getDay()]}</div>`).join(\'\')}</div>`:\'\'}`}\nfunction topList(t){\n  if(!t.length)return\'\';\n  return `<div class="card mt-3"><p class="font-bold mb-2">Lo que más vendes</p>${t.map(x=>`<div class="flex justify-between py-1.5 border-b last:border-0 border-stone-100"><span>${esc(x.nombre)} <span class="mut text-sm">x${x.cantidad}</span></span><b>${money(x.total)}</b></div>`).join(\'\')}</div>`}\nasync function vInicio(){\n  const r=await api(\'/resumen?dias=7\'),h=r.hoy,a=r.ayer;\n  const dif=a.total>0?Math.round((h.total-a.total)/a.total*100):null;\n  $(\'#app\').innerHTML=`<div class="p-4"><p class="mut">Hola, ${esc(S.nombre)}</p>\n  <div class="ink rounded-3xl p-5 mt-2"><p style="opacity:.7">Vendiste hoy</p>\n  <p class="text-5xl font-extrabold mt-1" style="color:#F2A900">${money(h.total)}</p>\n  <p class="text-sm mt-2" style="opacity:.8">${h.num} venta${h.num==1?\'\':\'s\'}${dif===null?\'\':` — ${dif>=0?\'subió\':\'bajó\'} ${Math.abs(dif)}% frente a ayer`}</p></div>\n  <div class="card mt-3"><p class="mut">Ganaste hoy</p><p class="text-3xl font-extrabold gan">${money(h.ganancia)}</p>\n  ${h.sin_costo>0?`<p class="text-sm mt-1" style="color:#B26A00">Vendiste ${money(h.sin_costo)} sin costo registrado. Agrega el costo en Productos para ver tu ganancia real.</p>`:\'\'}</div>\n  <div class="card mt-3"><p class="font-bold mb-3">Últimos 7 días</p>${bars(r.serie)}</div>\n  ${topList(r.top)}\n  <button onclick="go(\'vender\')" class="btn w-full mt-4 text-lg">Registrar una venta</button></div>`}\n\n/* ---------- vender ---------- */\nasync function vVender(){try{S.prods=await api(\'/productos\');localStorage.setItem(\'pr\',JSON.stringify(S.prods))}catch(e){if(e instanceof TypeError)S.prods=JSON.parse(localStorage.getItem(\'pr\')||\'[]\');else throw e}drawVender();sync()}\nfunction drawVender(){\n  if(S.calcOpen)return drawCalc();\n  const it=Object.values(S.cart),tot=it.reduce((s,c)=>s+c.p.precio*c.q,0),cnt=it.reduce((s,c)=>s+c.q,0);\n  const M=[[\'efectivo\',\'Efectivo\'],[\'yape\',\'Yape / Plin\'],[\'tarjeta\',\'Tarjeta\']];\n  $(\'#app\').innerHTML=`<div class="p-4 pb-48"><h2 class="text-2xl font-extrabold mb-3">Nueva venta</h2>\n  ${Q().length?`<p class="text-sm font-semibold mb-2" style="color:#B26A00">${Q().length} venta${Q().length==1?\'\':\'s\'} por sincronizar (sin internet)</p>`:\'\'}\n  ${S.prods.length?`<div class="grid grid-cols-2 gap-3">${S.prods.map(p=>`<button onclick="add(${p.id})" class="card text-left active:scale-95 transition relative"><p class="font-semibold leading-tight">${esc(p.nombre)}</p><p class="font-extrabold mt-2">${money(p.precio)}</p>${S.cart[p.id]?`<span class="absolute top-2 right-2 ink text-xs rounded-full px-2 py-0.5 font-bold">x${S.cart[p.id].q}</span>`:\'\'}</button>`).join(\'\')}</div>`\n  :`<div class="card"><p class="font-semibold">Aún no tienes productos</p><p class="mut text-sm mt-1">Créalos en la pestaña Productos, o registra la venta con un monto libre.</p></div>`}\n  <button onclick="libre()" class="w-full mt-4 rounded-2xl py-3 font-bold" style="border:2px dashed #1B1F3B">Calculadora: sumar montos</button></div>\n  ${cnt?`<div class="fixed inset-x-0 max-w-md mx-auto px-3" style="bottom:calc(4.3rem + env(safe-area-inset-bottom))"><div class="bg-white rounded-3xl shadow-2xl p-4" style="border:2px solid #1B1F3B">\n  ${S.sheet?`<div class="mb-3">${it.map(c=>`<div class="flex items-center justify-between py-1"><span class="flex-1">${esc(c.p.nombre)}</span><button onclick="chg(${c.p.id},-1)" class="w-9 h-9 rounded-full bg-stone-100 font-bold">−</button><b class="w-8 text-center">${c.q}</b><button onclick="chg(${c.p.id},1)" class="w-9 h-9 rounded-full bg-stone-100 font-bold">+</button></div>`).join(\'\')}\n  <div class="flex gap-2 mt-3">${M.map(([k,l])=>`<button onclick="S.metodo=\'${k}\';drawVender()" class="flex-1 rounded-xl py-2 text-sm font-bold ${S.metodo===k?\'ink\':\'bg-stone-100\'}">${l}</button>`).join(\'\')}</div></div>`:\'\'}\n  <div class="flex items-center gap-3"><button onclick="S.sheet=!S.sheet;drawVender()" class="flex-1 text-left"><p class="text-xs mut">${cnt} producto${cnt==1?\'\':\'s\'} · ${S.sheet?\'ocultar\':\'ver detalle\'}</p><p class="text-2xl font-extrabold">${money(tot)}</p></button><button onclick="cobrar()" class="btn px-8 text-lg">Cobrar</button></div></div></div>`:\'\'}`}\nfunction add(id){const c=S.cart[id]||(S.cart[id]={p:S.prods.find(x=>x.id==id),q:0});c.q++;navigator.vibrate?.(15);drawVender()}\nfunction chg(id,d){S.cart[id].q+=d;if(S.cart[id].q<=0)delete S.cart[id];if(!Object.keys(S.cart).length)S.sheet=false;drawVender()}\nconst Q=()=>JSON.parse(localStorage.getItem(\'q\')||\'[]\'),setQ=q=>localStorage.setItem(\'q\',JSON.stringify(q));\nasync function postVenta(body){\n  body.fecha=new Date().toISOString();\n  try{await api(\'/ventas\',{method:\'POST\',body});toast(\'Venta registrada\')}\n  catch(e){if(e instanceof TypeError){setQ([...Q(),body]);toast(\'Sin internet: venta guardada en tu celular\')}else throw e}\n  navigator.vibrate?.(60)}\nasync function sync(){\n  const q=Q();if(!q.length||!S.token)return;const rest=[];\n  for(const b of q){try{await api(\'/ventas\',{method:\'POST\',body:b})}catch(e){if(e instanceof TypeError||(e&&/terminó/.test(e.message)))rest.push(b)}}\n  setQ(rest);if(rest.length<q.length)toast(\'Ventas sincronizadas\');if(S.tab===\'vender\')drawVender()}\naddEventListener(\'online\',sync);\nasync function cobrar(){\n  try{await postVenta({items:Object.values(S.cart).map(c=>({producto_id:c.p.id,cantidad:c.q})),metodo:S.metodo});S.cart={};S.sheet=false;drawVender()}catch(e){if(e)toast(e.message)}}\n/* ---------- calculadora de montos ---------- */\nconst C={tape:[],cur:\'\'};\nfunction libre(){S.calcOpen=true;drawCalc()}\nfunction ctot(){return(C.tape.reduce((a,x)=>a+Math.round(x*100),0)+Math.round((parseFloat(C.cur)||0)*100))/100}\nfunction cp(k){\n  if(k===\'.\'){if(C.cur.includes(\'.\'))return;C.cur=(C.cur||\'0\')+\'.\'}\n  else{const d=C.cur.split(\'.\')[1];if(d!==undefined&&d.length>=2)return;if(C.cur.replace(\'.\',\'\').length>=8)return;C.cur=(C.cur===\'0\'?\'\':C.cur)+k}\n  navigator.vibrate?.(8);drawCalc()}\nfunction cmas(){const v=parseFloat(C.cur);if(v>0)C.tape.push(v);C.cur=\'\';drawCalc()}\nfunction cback(){if(C.cur)C.cur=C.cur.slice(0,-1);else C.tape.pop();drawCalc()}\nfunction cclear(){C.tape=[];C.cur=\'\';drawCalc()}\nasync function ccobrar(){\n  const v=parseFloat(C.cur);if(v>0)C.tape.push(v);C.cur=\'\';\n  const t=ctot();if(!(t>0)){drawCalc();return}\n  try{await postVenta({monto:t,metodo:S.metodo});C.tape=[];drawCalc()}catch(e){drawCalc();if(e)toast(e.message)}}\nfunction drawCalc(){\n  const t=ctot(),M=[[\'efectivo\',\'Efectivo\'],[\'yape\',\'Yape / Plin\'],[\'tarjeta\',\'Tarjeta\']],K=k=>`<button onclick="cp(\'${k}\')" class="kb">${k}</button>`;\n  $(\'#app\').innerHTML=`<div class="p-4"><div class="flex justify-between items-center mb-2"><button onclick="S.calcOpen=false;drawVender()" class="text-sm font-bold">← Volver</button><button onclick="cclear()" class="text-sm mut">Limpiar</button></div>\n  <div class="ink rounded-3xl p-4"><div class="flex flex-wrap gap-x-3 text-sm" style="opacity:.8;max-height:3.6rem;overflow:auto;min-height:1.4rem">${C.tape.map(x=>\'+ \'+money(x)).join(\'\')||\'Escribe un monto y toca +\'}</div>\n  <div class="text-right text-2xl font-bold mt-2" style="min-height:2rem">${C.cur?\'S/ \'+C.cur:\'\'}</div>\n  <div class="text-right text-4xl font-extrabold" style="color:#F2A900">${money(t)}</div></div>\n  <div class="flex gap-2 mt-3">${M.map(([k,l])=>`<button onclick="S.metodo=\'${k}\';drawCalc()" class="flex-1 rounded-xl py-2 text-sm font-bold ${S.metodo===k?\'ink\':\'bg-white\'}">${l}</button>`).join(\'\')}</div>\n  <div class="grid grid-cols-4 gap-2 mt-3" style="grid-auto-rows:3.6rem">${[\'7\',\'8\',\'9\'].map(K).join(\'\')}<button onclick="cback()" class="kb">⌫</button>${[\'4\',\'5\',\'6\'].map(K).join(\'\')}<button onclick="cmas()" class="kb kp">+</button>${[\'1\',\'2\',\'3\'].map(K).join(\'\')}<button onclick="ccobrar()" class="btn" style="grid-row:span 2">Cobrar</button><button onclick="cp(\'0\')" class="kb" style="grid-column:span 2">0</button>${K(\'.\')}</div></div>`}\n\n/* ---------- productos ---------- */\nasync function vProductos(){S.prods=await api(\'/productos\');drawProd()}\nfunction drawProd(){\n  $(\'#app\').innerHTML=`<div class="p-4"><div class="flex justify-between items-center mb-3"><h2 class="text-2xl font-extrabold">Productos</h2><button onclick="editP()" class="btn !py-2 !px-4">Agregar</button></div>\n  ${S.prods.map(p=>`<button onclick="editP(${p.id})" class="card w-full mb-2 flex justify-between items-center text-left"><div><p class="font-semibold">${esc(p.nombre)}</p>\n  <p class="text-xs" style="color:${p.costo==null?\'#B26A00\':\'#6B6F85\'}">${p.costo==null?\'Falta el costo\':\'Costo \'+money(p.costo)+\' — ganas \'+money(p.precio-p.costo)}</p></div><b>${money(p.precio)}</b></button>`).join(\'\')||\'<div class="card"><p class="font-semibold">Aún no hay productos</p><p class="mut text-sm mt-1">Toca Agregar y escribe el nombre y el precio. El costo es opcional, pero con él verás tu ganancia.</p></div>\'}</div>`}\nfunction editP(id){\n  const p=S.prods.find(x=>x.id==id)||{},m=document.createElement(\'div\');\n  m.id=\'modal\';m.className=\'fixed inset-0 z-50 flex items-end\';m.style.background=\'rgba(27,31,59,.5)\';\n  m.innerHTML=`<div class="bg-white w-full max-w-md mx-auto rounded-t-3xl p-5" style="padding-bottom:calc(1.25rem + env(safe-area-inset-bottom))"><h3 class="font-extrabold text-xl mb-3">${id?\'Editar producto\':\'Nuevo producto\'}</h3>\n  <input id="p_n" class="inp" placeholder="Nombre" value="${esc(p.nombre)}">\n  <input id="p_p" class="inp" type="number" inputmode="decimal" step="0.01" placeholder="Precio de venta (S/)" value="${p.precio??\'\'}">\n  <input id="p_c" class="inp" type="number" inputmode="decimal" step="0.01" placeholder="Costo (opcional)" value="${p.costo??\'\'}">\n  <button onclick="saveP(${id||0})" class="btn w-full">Guardar</button>\n  ${id?`<button onclick="delP(${id})" class="w-full mt-3 text-sm font-semibold" style="color:#B3261E">Eliminar producto</button>`:\'\'}\n  <button onclick="$(\'#modal\').remove()" class="w-full mt-2 text-sm mut">Cancelar</button></div>`;\n  document.body.appendChild(m)}\nasync function saveP(id){\n  const c=$(\'#p_c\').value;\n  try{await api(id?\'/productos/\'+id:\'/productos\',{method:id?\'PUT\':\'POST\',body:{nombre:$(\'#p_n\').value,precio:parseFloat($(\'#p_p\').value),costo:c===\'\'?null:parseFloat(c)}});\n  $(\'#modal\').remove();toast(\'Producto guardado\');vProductos()}catch(e){if(e)toast(e.message)}}\nasync function delP(id){if(!confirm(\'¿Eliminar este producto? Tus ventas anteriores no cambian.\'))return;\n  try{await api(\'/productos/\'+id,{method:\'DELETE\'});$(\'#modal\').remove();vProductos()}catch(e){if(e)toast(e.message)}}\n\n/* ---------- reportes ---------- */\nasync function vReportes(){\n  const [r,v]=await Promise.all([api(\'/resumen?dias=\'+S.dias),api(\'/ventas\')]);\n  const T=r.serie.reduce((a,d)=>({t:a.t+d.total,g:a.g+d.ganancia,n:a.n+d.num}),{t:0,g:0,n:0});\n  $(\'#app\').innerHTML=`<div class="p-4"><div class="flex justify-between items-center mb-3"><h2 class="text-2xl font-extrabold">Reportes</h2>\n  <div class="flex gap-1">${[7,30].map(d=>`<button onclick="S.dias=${d};vReportes()" class="rounded-full px-4 py-1.5 text-sm font-bold ${S.dias===d?\'ink\':\'bg-white\'}">${d} días</button>`).join(\'\')}</div></div>\n  <div class="grid grid-cols-2 gap-3"><div class="ink rounded-2xl p-4"><p class="text-sm" style="opacity:.7">Vendiste</p><p class="text-2xl font-extrabold" style="color:#F2A900">${money(T.t)}</p><p class="text-xs mt-1" style="opacity:.7">${T.n} ventas</p></div>\n  <div class="card"><p class="text-sm mut">Ganaste</p><p class="text-2xl font-extrabold gan">${money(T.g)}</p></div></div>\n  <div class="card mt-3">${bars(r.serie)}</div>${topList(r.top)}\n  <div class="card mt-3"><p class="font-bold mb-2">Últimas ventas</p>${v.map(x=>`<div class="flex items-center justify-between py-2 border-b last:border-0 border-stone-100"><div class="min-w-0"><p class="font-semibold">${money(x.total)} <span class="mut text-xs font-normal">${x.fecha.slice(8)}/${x.fecha.slice(5,7)} ${x.hora} · ${esc(x.metodo)}</span></p><p class="text-xs mut truncate">${esc(x.detalle)}</p></div><button onclick="anular(${x.id})" class="text-xs font-bold ml-2" style="color:#B3261E">Anular</button></div>`).join(\'\')||\'<p class="mut text-sm">Todavía no registraste ventas.</p>\'}</div>\n  <button onclick="logout()" class="w-full mt-4 text-sm mut">Cerrar sesión</button></div>`}\nasync function anular(id){if(!confirm(\'¿Anular esta venta?\'))return;try{await api(\'/ventas/\'+id,{method:\'DELETE\'});toast(\'Venta anulada\');vReportes()}catch(e){if(e)toast(e.message)}}\n\nif(\'serviceWorker\' in navigator)navigator.serviceWorker.register(\'/sw.js\');\ngo(\'inicio\');\n</script></body></html>\n', 'legal.html': '<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Mi Caja — Términos y privacidad</title>\n<style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:0 auto;padding:1.5rem;line-height:1.6;color:#1B1F3B;background:#F5F3EE}h1,h2{line-height:1.2}</style></head><body>\n<h1 id="terminos">Términos de uso</h1>\n<p>Mi Caja es una herramienta para anotar ventas y ver cuánto vendes y ganas. El servicio lo presta <b>[NOMBRE O RAZÓN SOCIAL]</b>, contacto: <b>[CORREO]</b>.</p>\n<ul><li><b>Prueba y plan:</b> al crear tu cuenta tienes 14 días de prueba. Después, para seguir registrando ventas, debes activar el plan mensual. Si no lo activas, podrás seguir viendo tus datos, pero no registrar nuevas ventas.</li>\n<li><b>Qué no es:</b> Mi Caja no emite boletas ni facturas electrónicas y no reemplaza a un contador ni tus obligaciones ante la SUNAT. Las cifras dependen de lo que tú registras.</li>\n<li><b>Tu cuenta:</b> eres responsable de tu contraseña y de los datos que ingresas.</li>\n<li><b>Disponibilidad:</b> hacemos lo posible por mantener el servicio activo, pero no garantizamos que funcione sin interrupciones. Te recomendamos exportar o anotar tus cierres importantes.</li>\n<li><b>Cancelación:</b> puedes dejar de usar el servicio cuando quieras y pedir que eliminemos tu cuenta escribiendo al correo de contacto.</li>\n<li><b>Cambios:</b> podemos actualizar estos términos y avisaremos dentro de la app.</li></ul>\n<h1 id="privacidad">Política de privacidad</h1>\n<p>Conforme a la Ley N.° 29733, Ley de Protección de Datos Personales (Perú):</p>\n<ul><li><b>Qué guardamos:</b> nombre de tu negocio, correo, contraseña (cifrada), tus productos, precios, costos y ventas.</li>\n<li><b>Para qué:</b> solo para que el servicio funcione y mostrarte tus reportes. No vendemos ni compartimos tus datos con terceros, salvo el proveedor de alojamiento necesario para operar la app.</li>\n<li><b>Quién ve tus ventas:</b> solo tú. Cada negocio ve únicamente su propia información.</li>\n<li><b>Tus derechos:</b> puedes pedir acceso, corrección o eliminación de tus datos escribiendo a <b>[CORREO]</b>.</li>\n<li><b>Conservación:</b> guardamos tus datos mientras tengas cuenta y los eliminamos cuando lo solicites.</li></ul>\n<p><small>Última actualización: diciembre de 2026.</small></p></body></html>\n', 'manifest.json': '{"name":"Mi Caja","short_name":"Mi Caja","start_url":"/","display":"standalone","background_color":"#F5F3EE","theme_color":"#1B1F3B","icons":[{"src":"/static/icon.svg","sizes":"any","type":"image/svg+xml","purpose":"any maskable"}]}\n', 'sw.js': "const C='micaja-v1';\nself.addEventListener('install',e=>{e.waitUntil(caches.open(C).then(c=>c.addAll(['/','/manifest.json'])));self.skipWaiting()});\nself.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x))))));\nself.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.pathname.startsWith('/api'))return;\ne.respondWith(fetch(e.request).then(r=>{const cp=r.clone();caches.open(C).then(c=>c.put(e.request,cp));return r}).catch(()=>caches.match(e.request)))});\n", 'icon.svg': '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" fill="#1B1F3B"/><text x="256" y="350" font-size="290" font-weight="800" font-family="sans-serif" text-anchor="middle" fill="#F2A900">S/</text></svg>\n'}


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
