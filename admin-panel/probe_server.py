#!/usr/bin/env python3
"""Проверка: отдаёт ли локальный сервер статику на 127.0.0.1:8000.

Только читает. Ничего не меняет. Не запускает сервер.
Использование:
    python3 probe_server.py
    python3 probe_server.py --port 8000 --path /admin-v1/
"""

import argparse
import http.client
import json
import socket
import sys


def probe(port, path, timeout=5.0):
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read(2000)
        conn.close()
        return {
            "path": path,
            "status": resp.status,
            "content_type": resp.getheader("Content-Type"),
            "bytes": len(body),
            "looks_like_html": b"<html" in body.lower() or b"<!doctype" in body.lower(),
        }
    except ConnectionRefusedError:
        return {"path": path, "error": "connection_refused", "hint": "сервер не слушает 127.0.0.1:%d" % port}
    except socket.timeout:
        return {"path": path, "error": "timeout"}
    except OSError as exc:
        return {"path": path, "error": type(exc).__name__, "detail": str(exc)[:200]}
    except Exception as exc:  # noqa: BLE001
        return {"path": path, "error": type(exc).__name__, "detail": str(exc)[:200]}


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--path", default="/admin-v1/")
    args = parser.parse_args(argv)

    print("== /health ==")
    print(json.dumps(probe(args.port, "/health"), ensure_ascii=False, indent=2))
    print("== %s ==" % args.path)
    static = probe(args.port, args.path)
    print(json.dumps(static, ensure_ascii=False, indent=2))

    print()
    if static.get("status") == 200 and static.get("looks_like_html"):
        print("ВЫВОД: сервер УЖЕ отдаёт статику по %s" % args.path)
        print("        Достаточно скопировать файлы в нужный каталог.")
        return 0
    if static.get("status") == 404:
        print("ВЫВОД: сервер работает, но %s не отдаёт (404)." % args.path)
        print("        Нужен патч статики: static_handler_patch.py (не применялся).")
        return 1
    if static.get("error"):
        print("ВЫВОД: сервер недоступен (%s)." % static["error"])
        print("        Сначала поднимите его или проверьте порт.")
        return 2
    print("ВЫВОД: неожиданный ответ — смотрите JSON выше.")
    return 3


if __name__ == "__main__":
    sys.exit(main())
