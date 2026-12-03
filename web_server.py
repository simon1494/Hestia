"""Loopback-only HTTP interface; intended to sit behind private Tailscale Serve."""
import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import threading
from urllib.parse import urlsplit, parse_qs

ROOT = Path(__file__).parent / 'web'


def serve(control, port=8092, host="127.0.0.1"):
    if host not in ("127.0.0.1", "0.0.0.0"):
        raise ValueError("Unsupported web bind address")
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, *_):
            pass

        def reply(self, code, data, kind='application/json; charset=utf-8'):
            content = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header('Content-Type', kind)
            self.send_header('Content-Length', str(len(content)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'same-origin')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            self.end_headers()
            self.wfile.write(content)

        def allowed_host(self):
            try:
                host = urlsplit('//' + self.headers.get('Host', '')).hostname or ''
            except ValueError:
                return False
            return host in ('127.0.0.1', 'localhost', '::1') or host.endswith('.ts.net')

        def do_GET(self):
            if not self.allowed_host():
                return self.reply(403, {'error': 'Host no permitido.'})
            path = urlsplit(self.path).path
            try:
                if path == '/api/state':
                    return self.reply(200, dict(control.snapshot(), token=control.token))
                if path.startswith('/api/jobs/'):
                    job = control.job(path.removeprefix('/api/jobs/'))
                    return self.reply(200, job) if job else self.reply(404, {'error': 'Solicitud no encontrada; puede haber expirado o Hestia se reinició.'})
                if path == '/api/releases':
                    query = parse_qs(urlsplit(self.path).query)
                    return self.reply(200, control.release(query.get('project', [''])[0], query.get('version', [''])[0]))
                if path == '/healthz':
                    return self.reply(200, {'status': 'ok'})
                files = {'/': 'index.html', '/index.html': 'index.html', '/styles.css': 'styles.css', '/app.js': 'app.js', '/dm-sans.woff2': 'dm-sans.woff2', '/docs.html': 'docs.html', '/theme.js': 'theme.js', '/favicon.svg': 'favicon.svg'}
                if path not in files:
                    return self.reply(404, {'error': 'Recurso no encontrado.'})
                file = ROOT / files[path]
                kind = mimetypes.guess_type(file.name)[0] or 'application/octet-stream'
                if file.suffix in ('.html', '.css', '.js'):
                    kind += '; charset=utf-8'
                self.reply(200, file.read_bytes(), kind)
            except ValueError as error:
                self.reply(409, {'error': str(error)[:300]})
            except Exception:
                self.reply(503, {'error': 'No se pudo leer el estado. Consultá el journal de Hestia.'})

        def do_POST(self):
            if not self.allowed_host():
                return self.reply(403, {'error': 'Host no permitido.'})
            origin = self.headers.get('Origin')
            host = self.headers.get('Host', '')
            # A cross-site page cannot obtain the per-process token via the same-origin policy.
            if (origin and urlsplit(origin).netloc != host) or self.headers.get('Sec-Fetch-Site') == 'cross-site' or not secrets.compare_digest(self.headers.get('X-Hestia-Token', ''), control.token):
                return self.reply(403, {'error': 'Origen o sesión inválidos. Recargá Hestia.'})
            if self.headers.get('Content-Type', '').split(';')[0] != 'application/json':
                return self.reply(415, {'error': 'Se requiere JSON.'})
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 131072:
                    return self.reply(413, {'error': 'Solicitud demasiado grande o vacía.'})
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise ValueError('Se requiere un objeto JSON.')
                path = urlsplit(self.path).path
                if path.startswith('/api/jobs/') and path.endswith('/cancel'):
                    return self.reply(200, control.cancel(path[len('/api/jobs/'):-len('/cancel')]))
                if not path.startswith('/api/actions/'):
                    return self.reply(404, {'error': 'Acción no encontrada.'})
                identifier = control.submit(path.removeprefix('/api/actions/'), payload)
                self.reply(202, {'job_id': identifier})
            except (ValueError, KeyError) as error:
                self.reply(409, {'error': str(error)[:300]})

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server
