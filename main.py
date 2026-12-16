#!/usr/bin/env python3
"""MPAGR (MULTIPLAY AGR manager).

Użycie:
  ./main.py run                 # proces główny: watch, zadania, API, SSH i pętla
  ./main.py run --no-ssh        # bez SSH
  ./main.py api                 # tylko API
  ./main.py web                 # tylko konsola web (api.ui_port)
  ./main.py ssh                 # tylko serwer SSH (blokuje terminal)
  ./main.py shell [--plain]     # konsola lokalna
  ./main.py worker              # tylko worker kolejki zadań
  ./main.py poll                # jednorazowy cykl porównania
  ./main.py status              # podsumowanie stanu
  ./main.py coa LOGIN [DOWN UP] # CoA
  ./main.py dis LOGIN           # Disconnect-Request
  ./main.py version
"""
from __future__ import annotations

import argparse
import json
import sys

from application.agr import VERSION, MPAGR
from application.mem import Mem


def usage():
    """Wypisuje wersję i pomoc."""
    print("MPAGR v%s" % VERSION)
    print("Copyright GRUPA MULTIPLAY")
    print()
    print(__doc__)


def _auth(app):
    """Zwraca AuthManager aplikacji, tworząc go w razie braku."""
    auth = getattr(app, "auth", None)
    if auth is None:
        from application.auth import AuthManager
        auth = AuthManager(app.cfg, app.logger)
        app.auth = auth
    return auth


def _local_principal(app):
    """Zwraca tożsamość użytkownika konsoli lokalnej albo None."""
    auth = _auth(app)
    factory = getattr(auth, "local_principal", None)
    if callable(factory):
        try:
            return factory()
        except Exception as exc:
            app.logger.log("exception", "local_principal: %s" % exc, "MAIN")
    return None


def _ssh_config(app):
    """Zwraca sekcję "ssh" konfiguracji."""
    return (app.cfg.get("ssh") or {})


def start_ssh(app, force=False):
    """Uruchamia serwer SSH w wątku; błąd nie przerywa procesu głównego."""
    cfg = _ssh_config(app)
    if not force and not cfg.get("enabled", False):
        app.logger.display("2v", "SSH wyłączony (ssh.enabled=false)", "SSH")
        return None
    if getattr(app, "ssh_server", None) is not None:
        return app.ssh_server
    try:
        from application.sshserver import SSHConsoleServer
    except Exception as exc:
        app.logger.display("e1", "SSH: brak modułu sshserver (%s)" % exc, "SSH")
        return None
    server = SSHConsoleServer(app, _auth(app), app.cfg, app.logger)
    if not server.start():
        app.logger.display("e1", "nie udało się uruchomić serwera SSH: %s" % (server.last_error or "-"),
                           "SSH")
        return None
    app.ssh_server = server
    return server


def stop_ssh(app):
    """Zatrzymuje serwer SSH, jeśli działa."""
    server = getattr(app, "ssh_server", None)
    if server is None:
        return False
    try:
        server.stop()
        app.logger.display("i", "SSH zatrzymany", "SSH")
    except Exception as exc:
        app.logger.log("exception", "SSH stop: %s" % exc, "SSH")
    app.ssh_server = None
    return True


def _report(app):
    """Zwraca stan aplikacji razem ze stanem serwera SSH."""
    status = app.status()
    ssh = getattr(app, "ssh_server", None)
    if ssh is not None:
        status["ssh"] = ssh.status()
    return status


def cmd_run(args):
    """Obsługuje polecenie run."""
    app = MPAGR(args.config)
    if not getattr(args, "no_ssh", False):
        server = start_ssh(app)
        if server is not None:
            app.logger.display("p1", "SSH dostępny na porcie %s" % server.port, "SSH")
    try:
        return app.run(with_api=False if args.no_api else None)
    finally:
        stop_ssh(app)


def cmd_api(args):
    """Obsługuje polecenie api."""
    app = MPAGR(args.config)
    if not app.acquire_lock():
        return 1
    try:
        app.start_api()
        start_ssh(app)
        for thread in list(app._threads.values()):
            thread.join()
    except KeyboardInterrupt:
        app.shutdown()
    finally:
        stop_ssh(app)
    return 0


def cmd_web(args):
    """Obsługuje polecenie web."""
    app = MPAGR(args.config)
    if not app.acquire_lock():
        return 1
    try:
        app.start_api()
        start_ssh(app)
        cfg = app.cfg.get("api", {}) or {}
        tls = bool((cfg.get("tls") or {}).get("enabled"))
        print("web: %s://%s:%s/ui   (api: %s:%s)" % (
            "https" if tls else "http", cfg.get("host", "127.0.0.1"),
            cfg.get("ui_port") or cfg.get("port", 8088),
            cfg.get("host", "127.0.0.1"), cfg.get("port", 8088)))
        for thread in list(app._threads.values()):
            thread.join()
    except KeyboardInterrupt:
        app.shutdown()
    finally:
        stop_ssh(app)
    return 0


def cmd_ssh(args):
    """Uruchamia sam serwer SSH i blokuje terminal (diagnostyka lub osobna usługa systemd)."""
    from application.sshserver import SSHConsoleServer

    app = MPAGR(args.config)
    if not app.acquire_lock():
        return 1
    server = SSHConsoleServer(app, _auth(app), app.cfg, app.logger)
    app.ssh_server = server
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop()
        app.shutdown()
    return 0


def cmd_shell(args):
    """Uruchamia konsolę lokalną."""
    from application.shell import Shell

    app = MPAGR(args.config)
    shell = Shell(app, plain=getattr(args, "plain", False))
    shell.principal = _local_principal(app)
    return shell.run()


def cmd_worker(args):
    """Uruchamia sam worker kolejki zadań."""
    app = MPAGR(args.config)
    try:
        app.jobs.worker()
    except KeyboardInterrupt:
        app.jobs.stop()
    return 0


def cmd_poll(args):
    """Wykonuje jeden cykl odczytu i porównania."""
    app = MPAGR(args.config)
    result = app.ppp.poll_once()
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    return 0 if result.get("status") == "ok" else 2


def cmd_status(args):
    """Wypisuje stan aplikacji w JSON."""
    app = MPAGR(args.config)
    print(json.dumps(_report(app), indent=2, ensure_ascii=False, default=str))
    return 0


def cmd_coa(args):
    """Wysyła CoA dla loginu."""
    app = MPAGR(args.config)
    payload = {"login": args.login, "wait": True}
    if args.down is not None and args.up is not None:
        payload["down"], payload["up"] = args.down, args.up
    elif args.down is not None:
        payload["down"] = payload["up"] = args.down
    job = app.jobs.submit("coa", payload, wait=True)
    print(json.dumps(job, indent=2, ensure_ascii=False, default=str))
    return 0 if (job or {}).get("status") == "done" else 2


def cmd_dis(args):
    """Rozłącza sesję loginu."""
    app = MPAGR(args.config)
    job = app.jobs.submit("disconnect", {"login": args.login, "wait": True,
                                         "reason": "cli"}, wait=True)
    print(json.dumps(job, indent=2, ensure_ascii=False, default=str))
    return 0 if (job or {}).get("status") == "done" else 2


def cmd_version(args):
    """Wypisuje wersję."""
    print("MPAGR v%s" % VERSION)
    return 0


def main(argv=None):
    """Parsuje argumenty i uruchamia wybrane polecenie."""
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--config", default=None, help="ścieżka do config.json")
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("run", help="proces główny (API, SSH, watch)")
    run.add_argument("--no-api", action="store_true", help="bez API/web")
    run.add_argument("--no-ssh", action="store_true", help="bez serwera SSH")
    run.set_defaults(func=cmd_run)

    sub.add_parser("api", help="API").set_defaults(func=cmd_api)
    sub.add_parser("web", help="konsola web (ui_port)").set_defaults(func=cmd_web)
    sub.add_parser("ssh", help="tylko serwer SSH").set_defaults(func=cmd_ssh)
    sub.add_parser("worker", help="worker kolejki zadań").set_defaults(func=cmd_worker)
    sub.add_parser("poll", help="jeden cykl porównania").set_defaults(func=cmd_poll)
    sub.add_parser("status", help="stan aplikacji").set_defaults(func=cmd_status)
    sub.add_parser("version", help="wersja").set_defaults(func=cmd_version)

    shell = sub.add_parser("shell", help="konsola lokalna")
    shell.add_argument("--plain", action="store_true")
    shell.set_defaults(func=cmd_shell)

    coa = sub.add_parser("coa", help="CoA")
    coa.add_argument("login")
    coa.add_argument("down", nargs="?", type=int)
    coa.add_argument("up", nargs="?", type=int)
    coa.set_defaults(func=cmd_coa)

    dis = sub.add_parser("dis", help="Disconnect-Request")
    dis.add_argument("login")
    dis.set_defaults(func=cmd_dis)

    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        usage()
        return 1
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())