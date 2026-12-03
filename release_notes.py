"""Read GitHub release notes without blocking the monitor or executing remote markup."""
from collections import OrderedDict
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, build_opener, HTTPRedirectHandler


def repository_from_source(source):
    if not isinstance(source, str):
        return None
    match = re.fullmatch(r'https://github\.com/([A-Za-z0-9_-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?', source)
    return match[1] if match else None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Never forward the repository token to a redirect destination.


class ReleaseNotes:
    def __init__(self):
        self.cache = OrderedDict()
        self.lock = threading.Lock()

    def get(self, repository, version):
        if not re.fullmatch(r'[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+', repository) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
            raise ValueError('Repositorio o versión no válidos para consultar una Release.')
        key = (repository, version)
        with self.lock:
            cached = self.cache.get(key)
            if cached and cached[0] > time.monotonic():
                return deepcopy(cached[1])
            result = self.fetch(repository, version)
            self.cache[key] = (time.monotonic() + (300 if result['status'] == 'available' else 60), result)
            self.cache.move_to_end(key)
            while len(self.cache) > 100:
                self.cache.popitem(last=False)
            return deepcopy(result)

    def fetch(self, repository, version):
        tag = 'v' + version
        result = {'status': 'unavailable', 'tag': tag, 'name': tag, 'body': '',
                  'url': f'https://github.com/{repository}/releases/tag/{tag}'}
        try:
            token_file = os.environ.get('HESTIA_GITHUB_TOKEN_FILE')
            token = Path(token_file).read_text().strip() if token_file else os.environ.get('HESTIA_GITHUB_TOKEN', '').strip()
            headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'Hestia-release-notes', 'X-GitHub-Api-Version': '2026-03-10'}
            if token:
                headers['Authorization'] = 'Bearer ' + token
            request = Request(f'https://api.github.com/repos/{repository}/releases/tags/{tag}', headers=headers)
            with build_opener(NoRedirect()).open(request, timeout=8) as response:
                raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise ValueError('Response too large')
            data = json.loads(raw)
            if data.get('tag_name') != tag or data.get('draft') or not isinstance(data.get('body'), (str, type(None))):
                raise ValueError('Unexpected release')
            result.update(status='available', name=str(data.get('name') or tag)[:200], body=(data.get('body') or 'Esta Release no tiene notas publicadas.')[:100000])
        except HTTPError as error:
            if error.code == 404:
                result['message'] = 'No se encontró la Release, o el repositorio es privado y falta acceso. Configurá un token de lectura en el servidor si corresponde.'
            elif error.code in (401, 403, 429):
                result['message'] = 'GitHub rechazó el acceso o alcanzó su límite. Revisá el token de lectura y volvé a intentar más tarde.'
            else:
                result['message'] = 'GitHub no está disponible. Las actualizaciones de contenedores siguen funcionando.'
        except Exception:
            result['message'] = 'No se pudieron consultar las notas. Revisá la conexión y la configuración del token en el servidor.'
        return result
