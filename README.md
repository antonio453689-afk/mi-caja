# Mi Caja
Variables de entorno en Render: DATABASE_URL, SECRET_KEY (obligatoria), ADMIN_KEY (para el panel), WHATSAPP (ej. 51999999999), PLAN_TEXTO (ej. "Plan: S/ 20 al mes, paga por Yape").
Build: `pip install -r requirements.txt` · Start: `uvicorn main:app --host 0.0.0.0 --port $PORT` · Health check: `/health`
Antes de publicar: completa [NOMBRE O RAZÓN SOCIAL] y [CORREO] en static/legal.html.
Activar un cliente que pagó (30 días):
  curl -X POST https://TU-APP/api/admin/negocios/ID/extender -H "X-Admin-Key: TU_ADMIN_KEY" -H "Content-Type: application/json" -d '{"dias":30}'
Ver clientes: GET /api/admin/negocios (mismo header). Cambiar clave: POST /api/admin/negocios/ID/clave {"password":"nueva123"}
