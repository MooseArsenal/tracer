"""Run Tracer: `python -m server` (or `tracer-server`).

Environment:
  TRACER_HOST            bind address (default 127.0.0.1)
  TRACER_PORT            bind port (default 8050)
  TRACER_DATA_DIR        where the ledger and your rules are kept (default ./data)
  TRACER_RUN             set to 1 to allow tests to be run on this machine
                         (loopback binds only; use a lab machine)
  TRACER_ATOMICS         path to an Atomic Red Team `atomics` folder to list its tests
  TRACER_ALLOW_IMPORTED  set to 1 to allow those imported tests to be run
  TRACER_ACCESS_TOKEN    require this bearer token on /api (24+ characters);
                         mandatory when binding anything but loopback
  TRACER_TLS_CERT/KEY    paths to a cert/key to serve HTTPS
  TRACER_BEHIND_TLS      set to 1 behind an HTTPS reverse proxy
  TRACER_PUBLIC_HOST     extra host[:port] the app is reached at (behind a proxy)
  TRACER_ALLOW_INSECURE  set to 1 to permit a non-loopback bind without TLS
"""
import ipaddress
import os
import sys


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_bind(host: str, tls: bool, env=os.environ) -> str | None:
    """Return a reason to refuse this bind, or None when it is acceptable."""
    if is_loopback(host):
        return None
    if len(env.get("TRACER_ACCESS_TOKEN", "")) < 24:
        return (f"Refusing to bind {host} without an access token.\n"
                "Tracer has no accounts: on a network, set TRACER_ACCESS_TOKEN "
                "to a random value of 24+ characters.")
    if not tls and env.get("TRACER_BEHIND_TLS") != "1" and env.get("TRACER_ALLOW_INSECURE") != "1":
        return (f"Refusing to bind {host} over plaintext HTTP.\n"
                "Set TRACER_TLS_CERT and TRACER_TLS_KEY, put it behind an HTTPS proxy "
                "(TRACER_BEHIND_TLS=1), or, for a trusted private network only, "
                "set TRACER_ALLOW_INSECURE=1.")
    return None


def main() -> None:
    import uvicorn

    host = os.environ.get("TRACER_HOST", "127.0.0.1")
    port = int(os.environ.get("TRACER_PORT", "8050"))
    cert, key = os.environ.get("TRACER_TLS_CERT"), os.environ.get("TRACER_TLS_KEY")
    tls = bool(cert and key)
    problem = check_bind(host, tls)
    if problem:
        sys.stderr.write(f"\n{problem}\n\n")
        raise SystemExit(2)
    if os.environ.get("TRACER_RUN") == "1" and not is_loopback(host):
        sys.stderr.write("\nTRACER_RUN is ignored: tests only run when Tracer is bound to loopback.\n\n")
    os.environ.setdefault("TRACER_HOST", host)
    os.environ.setdefault("TRACER_PORT", str(port))
    ssl_kwargs = {"ssl_certfile": cert, "ssl_keyfile": key} if tls else {}
    uvicorn.run("server.app:app", host=host, port=port, server_header=False, **ssl_kwargs)


if __name__ == "__main__":
    main()
