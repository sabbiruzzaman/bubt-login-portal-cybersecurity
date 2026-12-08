"""Convenience server runner supporting HTTP (dev) and HTTPS (TLS)."""

from __future__ import annotations

from pathlib import Path

import uvicorn

from app.config import BASE_DIR, get_settings


def main() -> None:
    settings = get_settings()
    cert_file = BASE_DIR / "certs" / "localhost.crt"
    key_file = BASE_DIR / "certs" / "localhost.key"

    kwargs: dict = {
        "app": "app.main:app",
        "host": settings.host,
        "port": settings.port,
        "server_header": False,
        "date_header": True,
        "reload": False,
    }

    if settings.https_redirect and cert_file.exists() and key_file.exists():
        kwargs["ssl_certfile"] = str(cert_file)
        kwargs["ssl_keyfile"] = str(key_file)

    uvicorn.run(**kwargs)


if __name__ == "__main__":
    main()
