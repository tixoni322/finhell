import argparse
import http.client
import json
import os
import posixpath
import urllib.parse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

TARGET_HOST = "127.0.0.1"
TARGET_PORT = 8002


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, str(default))))
    except ValueError:
        return default


MAX_BODY_BYTES = _env_int("FINHELL_MAX_BODY_BYTES", 1024 * 1024)


class LanHandler(SimpleHTTPRequestHandler):
    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        ".wasm": "application/wasm",
        ".mjs": "text/javascript",
        ".js": "text/javascript",
        ".json": "application/json",
    }

    def log_message(self, format, *args):
        print(f"{self.address_string()} {format % args}", flush=True)

    def send_header(self, keyword, value):
        # Не раскрываем версию Python/HTTP-сервера в заголовке Server.
        if keyword.lower() == "server":
            return
        super().send_header(keyword, value)

    def _proxy(self):
        raw_length = self.headers.get("Content-Length", "0") or "0"
        try:
            length = int(raw_length)
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return
        if length < 0:
            self.send_error(400, "Invalid Content-Length")
            return
        if length > MAX_BODY_BYTES:
            payload = json.dumps(
                {
                    "detail": {
                        "code": "request_too_large",
                        "message": "Слишком большое тело запроса.",
                        "max_bytes": MAX_BODY_BYTES,
                    }
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self.send_response(413)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        body = self.rfile.read(length) if length else None
        headers = {
            key: value
            for key, value in self.headers.items()
            if key.lower()
            not in {
                "host",
                "connection",
                "accept-encoding",
                "transfer-encoding",
                "x-forwarded-for",
            }
        }
        # Сообщаем бэкенду реальный адрес клиента; бэкенд доверяет этому
        # заголовку только от loopback-прокси.
        headers["X-Forwarded-For"] = self.client_address[0]
        connection = http.client.HTTPConnection(TARGET_HOST, TARGET_PORT, timeout=600)
        try:
            connection.request(self.command, self.path, body=body, headers=headers)
            response = connection.getresponse()
            data = response.read()
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() in {
                    "transfer-encoding",
                    "connection",
                    "content-encoding",
                    "content-length",
                    "date",
                }:
                    continue
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        finally:
            connection.close()

    def _is_api(self):
        return self.path == "/api" or self.path.startswith("/api/")

    def do_GET(self):
        if self._is_api():
            return self._proxy()
        return super().do_GET()

    def do_HEAD(self):
        if self._is_api():
            return self._proxy()
        return super().do_HEAD()

    def do_POST(self):
        if self._is_api():
            return self._proxy()
        self.send_error(404)

    def do_PUT(self):
        if self._is_api():
            return self._proxy()
        self.send_error(404)

    def do_PATCH(self):
        if self._is_api():
            return self._proxy()
        self.send_error(404)

    def do_DELETE(self):
        if self._is_api():
            return self._proxy()
        self.send_error(404)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def send_head(self):
        path = self.translate_path(self.path)
        parsed = urllib.parse.urlparse(self.path)
        base = posixpath.basename(parsed.path)
        if not os.path.exists(path) and "." not in base:
            self.path = "/index.html"
        return super().send_head()

    def end_headers(self):
        # API-ответы уже получают заголовки от FastAPI; статической
        # веб-сборке добавляем базовые защитные заголовки здесь.
        if not self._is_api():
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Permissions-Policy",
                "geolocation=(), microphone=(), camera=(), payment=()",
            )
        super().end_headers()


def main():
    global TARGET_PORT
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", required=True)
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--proxy-port", type=int, default=TARGET_PORT)
    args = parser.parse_args()
    TARGET_PORT = args.proxy_port
    handler = partial(LanHandler, directory=args.dir)
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(
        f"Finhell LAN: http://{args.host}:{args.port} -> {args.dir} (api -> "
        f"{TARGET_HOST}:{args.proxy_port})",
        flush=True,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
