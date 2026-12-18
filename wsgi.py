"""Production WSGI entry point (gunicorn wsgi:app).

The dashboard is read-only, so it is safe to serve publicly: it exposes no
endpoint that can launch a scan or write data (see tests). The scanning layer
(recon.py, vapt.py) is CLI-only and scope-locked to the lab, and is never
invoked here.

The served database is chosen by the VULNCHRONIX_DB_PATH environment variable,
falling back to the local default. On Render this points at the committed demo
database (data/demo.db).
"""
import os

from werkzeug.middleware.proxy_fix import ProxyFix

import config
from app import create_app

db_path = os.environ.get("VULNCHRONIX_DB_PATH") or config.DB_PATH
app = create_app(db_path)
# Render ends HTTPS at its proxy and forwards plain HTTP. Trusting one
# X-Forwarded-Proto lets the app see https, so the session cookie gets the
# Secure flag and the CSRF Origin check compares against https://host.
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1)

if __name__ == "__main__":
    # Local check only; in production gunicorn imports `app` above.
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="127.0.0.1", port=port)
