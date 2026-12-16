#!/usr/bin/env python3
"""Минимальный обратимый патч: обработчик статики для stdlib HTTPServer.

НЕ ПРИМЕНЯЕТСЯ АВТОМАТИЧЕСКИ. Это отдельный файл-предложение.

Как встроить (одна строка + один метод):

    import static_handler_patch

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if static_handler_patch.serve(self, STATIC_DIR):
                return
            ... существующая логика ...

Или без правки main.py вообще — обёрткой:

    static_handler_patch.monkeypatch(Handler, STATIC_DIR)

Безопасность:
  * только GET/HEAD;
  * только файлы из белого списка расширений;
  * realpath + проверка префикса — ‘..’ и симлинки наружу не проходят;
  * никаких листингов каталогов;
  * только 127.0.0.1 (сервер уже так привязан — мы его не трогаем).
"""

import mimetypes
import os
import posixpath
import urllib.parse

ALLOWED_EXT = {".html", ".js", ".css", ".svg", ".png", ".ico", ".woff2", ".map", ".json"}
MAX_FILE = 8 * 1024 * 1024
URI_PREFIX = "/admin-v1"


def _safe_path(static_dir, url_path):
    """Возвращает абсолютный путь файла или None, если путь недопустим."""
    rel = urllib.parse.unquote(url_path)
    rel = posixpath.normpath(rel)
    if rel.startswith("/"):
        rel = rel[1:]
    if rel in ("", "."):
        rel = "index.html"
    if rel.startswith("../") or ".." in rel.split("/"):
        return None
    root = os.path.realpath(static_dir)
    target = os.path.realpath(os.path.join(root, rel))
    if target != root and not target.startswith(root + os.sep):
        return None
    if not os.path.isfile(target):
        return None
    if os.path.splitext(target)[1].lower() not in ALLOWED_EXT:
        return None
    if os.path.getsize(target) > MAX_FILE:
        return None
    return target


def serve(handler, static_dir, prefix=URI_PREFIX):
    """Пытается отдать статику. True = запрос обслужен, False = не наш путь."""
    path = urllib.parse.urlsplit(handler.path).path
    if not (path == prefix or path.startswith(prefix + "/")):
        return False

    if handler.command not in ("GET", "HEAD"):
        handler.send_error(405)
        return True

    rel = path[len(prefix):]
    if rel in ("", "/"):
        rel = "/index.html"

    target = _safe_path(static_dir, rel)
    if target is None:
        handler.send_error(404)
        return True

    ctype, _ = mimetypes.guess_type(target)
    ctype = ctype or "application/octet-stream"
    try:
        with open(target, "rb") as handle:
            body = handle.read()
    except OSError:
        handler.send_error(500)
        return True

    handler.send_response(200)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-cache")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.end_headers()
    if handler.command != "HEAD":
        handler.wfile.write(body)
    return True


def monkeypatch(handler_class, static_dir, prefix=URI_PREFIX):
    """Вариант без правки main.py: подменяет do_GET у класса-обработчика."""
    original = handler_class.do_GET

    def do_GET(self):
        if serve(self, static_dir, prefix):
            return
        return original(self)

    handler_class.do_GET = do_GET
    return original
