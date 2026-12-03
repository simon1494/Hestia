"""Web control plane. All writes and Docker actions run on the monitor thread."""
from collections import deque
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading
import time

import compose_updates as compose
from release_notes import ReleaseNotes, repository_from_source


def stamp():
    return datetime.now(timezone.utc).isoformat()


def revision(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def safe_error(error):
    if isinstance(error, (ValueError, compose.ComposeError)):
        return str(error)[:400]
    return "No se pudo completar la operación. Revisá Docker, las credenciales del registro y el journal de Hestia."


def atomic_config(path, config):
    path = Path(path)
    backup = path.with_name(path.name + '.' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f') + '.bak')
    with backup.open('xb') as stream:
        stream.write(path.read_bytes())
    os.chmod(backup, 0o600)
    fd, temporary = tempfile.mkstemp(prefix='.hestia-config-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(config, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def entries(config):
    for kind, key in (('container', 'containers'), ('compose', 'compose_projects')):
        for target in config.get(key, []):
            yield kind + ':' + target['name'], kind, target


def find_target(config, identifier):
    return next((row for row in entries(config) if row[0] == identifier), None)


def validate_public_target(data):
    kind = data.get('kind')
    name = data.get('name', '')
    if not isinstance(name, str) or not compose.NAME.fullmatch(name):
        raise ValueError('El nombre debe contener letras, números, puntos, guiones o guiones bajos.')
    enabled = data.get('enabled', False)
    if not isinstance(enabled, bool):
        raise ValueError('Estado automático inválido.')
    if kind == 'container':
        image = data.get('image', '')
        if not isinstance(image, str) or not re.fullmatch(r'[a-z0-9][a-z0-9./_:-]*', image):
            raise ValueError('Indicá una referencia de imagen válida, sin credenciales.')
        return kind, {'name': name, 'image': image, 'enabled': enabled}
    if kind != 'compose':
        raise ValueError('Tipo de proyecto inválido.')
    target = {key: data.get(key) for key in ('name', 'project_name', 'directory', 'file', 'env_file', 'version_variable', 'compatibility', 'services')}
    target['enabled'] = enabled
    compose.validate_targets([target])
    return kind, target


class Control:
    def __init__(self, config_path, state, client, load_config, checker):
        self.path = Path(config_path)
        self.state, self.client = state, client
        self.load_config, self.checker = load_config, checker
        self.config = load_config(self.path)
        self.loaded_revision = revision(self.path)
        self.lock = threading.RLock()
        self.queue = deque()
        self.jobs = {}
        self.releases = ReleaseNotes()
        self.token = secrets.token_urlsafe(32)
        self.busy = None
        self.last_job = None
        self.projects = []
        self.checked = {}
        self.events = deque(state.data.get('web_events', []), maxlen=100)
        self.next_check = time.monotonic() + self.config['interval']
        self.next_refresh = 0
        self.config_error = ''
        self.event('started', 'Interfaz iniciada. Esperando el próximo ciclo.', persist=False)

    def event(self, action, message, target=None, persist=True):
        with self.lock:
            self.events.appendleft({'time': stamp(), 'action': action, 'message': message, 'target': target})
            if persist:
                self.state.data['web_events'] = list(self.events)
                self.state.save()

    def snapshot(self):
        with self.lock:
            return deepcopy({'projects': self.projects, 'settings': {key: self.config.get(key, True) for key in ('interval', 'health_timeout', 'stop_timeout', 'automatic')},
                'revision': self.loaded_revision, 'busy': self.busy, 'last_job': self.last_job, 'events': list(self.events),
                'jobs': list(self.jobs.values()), 'queue_limit': 32,
                'config_error': self.config_error, 'recovery_pending': bool(self.state.data.get('transaction') or self.state.data.get('compose_transaction')),
                'next_check_seconds': max(0, round(self.next_check-time.monotonic())) if self.config.get('automatic', True) else None})

    def submit(self, action, payload):
        if not isinstance(payload, dict) or (payload.get('id') is not None and not isinstance(payload['id'], str)):
            raise ValueError('El identificador del proyecto debe ser texto.')
        if action not in ('check', 'update', 'retry', 'save', 'remove', 'settings', 'discover', 'recover'):
            raise ValueError('Acción desconocida.')
        with self.lock:
            if len(self.queue) >= 32:
                raise ValueError('La cola está completa (32 pendientes). Esperá o cancelá una solicitud.')
            # Keep all pending/running jobs and the most recent completed outcomes.
            for old_id in list(self.jobs):
                if len(self.jobs) < 128:
                    break
                if self.jobs[old_id]['status'] not in ('queued', 'running'):
                    del self.jobs[old_id]
            identifier = secrets.token_hex(8)
            payload = deepcopy(payload)
            if action in ('update', 'retry'):
                payload['_target_config'] = deepcopy(find_target(self.config, payload.get('id')))
            self.queue.append((identifier, action, payload))
            self.jobs[identifier] = {'id': identifier, 'action': action, 'target': payload.get('id'),
                                    'status': 'queued', 'created_at': stamp()}
            return identifier

    def job(self, identifier):
        with self.lock:
            return deepcopy(self.jobs.get(identifier))

    def cancel(self, identifier):
        with self.lock:
            job = self.jobs.get(identifier)
            if not job or job['status'] != 'queued':
                raise ValueError('Solo se pueden cancelar solicitudes pendientes.')
            self.queue = deque(row for row in self.queue if row[0] != identifier)
            job.update(status='cancelled', finished_at=stamp())
            # HTTP threads never write the recovery journal or configuration.
            return deepcopy(job)

    def release(self, identifier, version):
        with self.lock:
            project = next((p for p in self.projects if p['id'] == identifier), None)
            if not project:
                raise ValueError('Proyecto no encontrado.')
            sources = {s.get('repository') for s in project['services'] if s.get('version') == version}
            checked = self.checked.get(identifier) or {}
            if checked.get('version') == version:
                sources.add(checked.get('repository'))
            sources.discard(None)
            sources.discard('')
            if len(sources) != 1:
                raise ValueError('Esta versión no declara un repositorio GitHub único. Comprobá las imágenes nuevamente.')
            repository = sources.pop()
        # Network access is separate from the monitor lock and operation queue.
        return self.releases.get(repository, version)

    def refresh(self):
        projects = []
        for identifier, kind, target in entries(self.config):
            item = {'id': identifier, 'kind': kind, 'config': deepcopy(target), 'services': [], 'error': '', 'check': self.checked.get(identifier), 'failed': bool(self.state.data.get('failed_compose' if kind == 'compose' else 'failed_images', {}).get(target['name']))}
            if kind == 'compose':
                try:
                    item['version'] = compose.current_version(target)
                except Exception as error:
                    item['error'] = safe_error(error)
                names = target['services'].items()
            else:
                names = [(target['name'], target.get('image', ''))]
            for name, channel in names:
                service = {'name': name, 'channel': channel, 'state': 'missing', 'health': 'missing', 'version': '', 'image_id': ''}
                try:
                    if kind == 'compose':
                        containers = self.client.containers.list(all=True, filters={'label': ['com.docker.compose.project='+target['project_name'], 'com.docker.compose.service='+name, 'com.docker.compose.oneoff=False']})
                        if len(containers) != 1:
                            raise ValueError('No existe exactamente un contenedor para este servicio.')
                        container = containers[0]
                    else:
                        container = self.client.containers.get(name)
                    container.reload()
                    status = container.attrs.get('State', {})
                    labels = container.image.attrs.get('Config', {}).get('Labels') or {}
                    service.update(state=status.get('Status', 'unknown'), health=status.get('Health', {}).get('Status', 'none'),
                        version=labels.get('org.opencontainers.image.version', ''), image_id=container.image.id[:19],
                        repository=repository_from_source(labels.get('org.opencontainers.image.source', '')))
                except Exception:
                    service['state'] = 'unavailable'
                item['services'].append(service)
            projects.append(item)
        with self.lock:
            self.projects = projects
        self.next_refresh = time.monotonic() + 5

    def discover(self, data):
        # Docker config may contain secrets. Return only selected service metadata.
        proposed = dict(data, kind='compose', services={'placeholder': 'ghcr.io/hestia/placeholder:latest'}, compatibility=data.get('compatibility') or 'pending')
        _, target = validate_public_target(proposed)
        version = compose.current_version(target)
        model = compose.compose_model(target)
        services = []
        for name, service in model.get('services', {}).items():
            health = service.get('healthcheck') or {}
            image = service.get('image', '')
            eligible = bool(image and not service.get('profiles') and health.get('test') and not health.get('disable') and health['test'][0] != 'NONE')
            repository = image.rsplit(':', 1)[0] if ':' in image.rsplit('/', 1)[-1] else image
            services.append({'name': name, 'image': image, 'channel': repository+':latest', 'eligible': eligible})
        return {'version': version, 'services': services}

    def check(self, identifier):
        row = find_target(self.config, identifier)
        if not row:
            raise ValueError('Proyecto no encontrado.')
        _, kind, target = row
        result = {'time': stamp(), 'status': 'current', 'message': 'Sin novedades.', 'version': None}
        if kind == 'compose':
            current = compose.current_version(target)
            containers = compose.containers_for(self.client, target)
            compose.healthy(containers)
            compose.validate_model(target, compose.compose_model(target), current)
            # Read release labels even if the schema differs, so the UI explains the block.
            images = {name: self.client.images.pull(channel) for name, channel in target['services'].items()}
            labels = [image.attrs.get('Config', {}).get('Labels') or {} for image in images.values()]
            versions = {label.get('org.opencontainers.image.version') for label in labels}
            schemas = {label.get('io.hestia.compatibility') for label in labels}
            commits = {label.get('org.opencontainers.image.revision') for label in labels}
            if len(versions) != 1 or len(commits) != 1 or None in commits or '' in commits:
                raise ValueError('Publicación incompleta: las imágenes no pertenecen a la misma entrega.')
            version = next(iter(versions))
            if not isinstance(version, str) or not compose.VERSION.fullmatch(version):
                raise ValueError('La imagen no declara una versión válida.')
            result['version'] = version
            sources = {repository_from_source(label.get('org.opencontainers.image.source', '')) for label in labels}
            result['repository'] = next(iter(sources)) if len(sources) == 1 else None
            if schemas != {target['compatibility']}:
                result.update(status='blocked', message='Cambió el esquema compatible. Respaldá y migrá la base fuera de Hestia antes de registrar la nueva compatibilidad.')
            elif any(images[name].id != container.image.id for name, container in containers.items()):
                if tuple(map(int, version.split('.'))) <= tuple(map(int, current.split('.'))):
                    result.update(status='blocked', message='El canal no ofrece una versión posterior a la instalada.')
                else:
                    result.update(status='available', message='Hay una versión compatible. Se validará nuevamente al actualizar.')
        else:
            container = self.client.containers.get(target['name'])
            image = self.client.images.pull(target.get('image') or container.attrs['Config']['Image'])
            labels = image.attrs.get('Config', {}).get('Labels') or {}
            result.update(version=labels.get('org.opencontainers.image.version'),
                          repository=repository_from_source(labels.get('org.opencontainers.image.source', '')))
            if image.id != container.image.id:
                import monitor
                monitor.replacement_config(container, image, 'web-preflight')
                result.update(status='available', message='Hay una nueva imagen para este contenedor.')
        self.checked[identifier] = result
        return result

    def execute(self, action, payload):
        if action in ('save', 'remove', 'settings'):
            if self.state.data.get('transaction') or self.state.data.get('compose_transaction'):
                raise ValueError('Primero resolvé la recuperación pendiente; no se puede cambiar la configuración.')
            if payload.get('revision') != revision(self.path):
                raise ValueError('La configuración cambió. Recargá antes de guardar.')
            config = deepcopy(self.config)
            if action == 'settings':
                for key in ('interval', 'health_timeout', 'stop_timeout'):
                    value = payload.get(key)
                    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 86400:
                        raise ValueError('Los tiempos deben ser enteros entre 1 y 86400 segundos.')
                    config[key] = value
                if not isinstance(payload.get('automatic'), bool):
                    raise ValueError('Estado automático inválido.')
                config['automatic'] = payload['automatic']
            else:
                original = find_target(config, payload.get('id'))
                if payload.get('id') and not original:
                    raise ValueError('Proyecto no encontrado.')
                if action == 'save':
                    kind, target = validate_public_target(payload.get('target', {}))
                    identifier = kind+':'+target['name']
                    if find_target(config, identifier) and (not original or original[0] != identifier):
                        raise ValueError('Ya existe un proyecto con ese nombre.')
                    only_toggle = original and dict(original[2], enabled=target['enabled']) == target
                    if kind == 'compose' and not only_toggle:
                        compose.validate_model(target, compose.compose_model(target), compose.current_version(target))
                        if original and target['compatibility'] != original[2].get('compatibility'):
                            if not payload.get('acknowledge_schema'):
                                raise ValueError('Confirmá que respaldaste y aplicaste la migración antes de cambiar la compatibilidad.')
                            containers = compose.containers_for(self.client, target)
                            compose.healthy(containers)
                            if any((c.image.attrs.get('Config', {}).get('Labels') or {}).get('io.hestia.compatibility') != target['compatibility'] for c in containers.values()):
                                raise ValueError('Los contenedores instalados todavía no declaran la nueva compatibilidad.')
                if original:
                    config['compose_projects' if original[1] == 'compose' else 'containers'].remove(original[2])
                if action == 'save':
                    config.setdefault('compose_projects' if kind == 'compose' else 'containers', []).append(target)
            # Validate through the same loader before replacing the live file.
            fd, temporary = tempfile.mkstemp(dir=self.path.parent)
            try:
                with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                    json.dump(config, stream)
                self.load_config(temporary)
            finally:
                os.unlink(temporary)
            atomic_config(self.path, config)
            self.config = self.load_config(self.path)
            self.loaded_revision = revision(self.path)
            self.next_check = time.monotonic() + self.config['interval']
            self.checked.clear()
            return {'message': 'Configuración guardada; respaldo creado.'}
        if (self.state.data.get('transaction') or self.state.data.get('compose_transaction')) and action != 'recover':
            raise ValueError('Primero resolvé la recuperación pendiente.')
        if action == 'discover':
            return self.discover(payload['target'])
        if action == 'check':
            return self.check(payload.get('id'))
        if not payload.get('confirm'):
            raise ValueError('La operación requiere confirmación explícita.')
        if action == 'recover':
            config = dict(self.config, containers=[], compose_projects=[])
        else:
            if not payload.get('confirm'):
                raise ValueError('La actualización requiere confirmación explícita.')
            row = find_target(self.config, payload.get('id'))
            if not row:
                raise ValueError('Proyecto no encontrado.')
            if '_target_config' in payload and payload['_target_config'] != row:
                raise ValueError('El proyecto cambió mientras esperaba. Revisá y confirmá nuevamente la actualización.')
            if action == 'update' and payload.get('expected_version'):
                fresh = self.check(payload.get('id'))
                if fresh.get('status') == 'current':
                    return {'message': 'El proyecto ya está actualizado.'}
                if fresh.get('status') != 'available' or fresh.get('version') != payload['expected_version']:
                    raise ValueError('La versión disponible cambió. Comprobá y confirmá nuevamente la actualización.')
            _, kind, target = row
            config = dict(self.config, containers=[], compose_projects=[])
            config['containers' if kind == 'container' else 'compose_projects'] = [dict(target, enabled=True)]
        if not self.checker(self.client, config, self.state, False, action == 'retry'):
            raise ValueError('La actualización no se completó. El journal del servicio contiene el diagnóstico; se conserva el mecanismo de recuperación.')
        self.checked.pop(payload.get('id'), None)
        return {'message': 'Operación completada. Estado de los servicios actualizado.'}

    def tick(self):
        with self.lock:
            if self.busy:
                return
            job = self.queue.popleft() if self.queue else None
            if job:
                self.jobs[job[0]].update(status='running', started_at=stamp())
                self.busy = deepcopy(self.jobs[job[0]])
            automatic = job is None and time.monotonic() >= self.next_check
            if automatic:
                self.busy = {'action': 'automatic', 'id': 'automatic'}
        if job:
            identifier, action, payload = job
            try:
                self.config = self.load_config(self.path)
                self.loaded_revision = revision(self.path)
                result = self.execute(action, payload)
                outcome = {'id': identifier, 'status': 'done', 'result': result}
                self.event(action, result.get('message', 'Operación completada.'), payload.get('id'))
            except Exception as error:
                if action == 'check':
                    self.checked.pop(payload.get('id'), None)
                outcome = {'id': identifier, 'status': 'error', 'error': safe_error(error)}
                self.event('error', outcome['error'], payload.get('id'))
            finally:
                with self.lock:
                    self.jobs[identifier].update(outcome, finished_at=stamp())
                    self.last_job = deepcopy(self.jobs[identifier])
                    self.busy = None
                self.next_refresh = 0
        elif automatic:
            try:
                self.config = self.load_config(self.path)
                self.loaded_revision = revision(self.path)
                self.config_error = ''
                if self.config.get('automatic', True) or self.state.data.get('transaction') or self.state.data.get('compose_transaction'):
                    selected = self.config if self.config.get('automatic', True) else dict(self.config, containers=[], compose_projects=[])
                    success = self.checker(self.client, selected, self.state)
                    self.event('automatic', 'Ciclo automático completado.' if success else 'Un proyecto requiere atención. Consultá su estado y el journal.')
            except Exception as error:
                self.config_error = safe_error(error)
                self.event('error', self.config_error)
            finally:
                self.next_check = time.monotonic() + self.config['interval']
                with self.lock:
                    self.busy = None
                self.next_refresh = 0
        if time.monotonic() >= self.next_refresh:
            self.refresh()
