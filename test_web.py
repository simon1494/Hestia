"""Control-plane regression tests; no live Docker changes."""
import http.client
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import monitor
from web_control import Control, revision, safe_error
from web_server import serve


class ControlTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'hestia.json'
        self.path.write_text(json.dumps({'automatic': False, 'containers': [{'name': 'web', 'image': 'nginx:alpine', 'enabled': True}]}))
        self.state = monitor.State(Path(directory.name) / 'state')
        self.client = MagicMock()
        self.checker = MagicMock(return_value=True)
        self.control = Control(self.path, self.state, self.client, monitor.load_config, self.checker)

    def mutate(self, action, **payload):
        return self.control.execute(action, dict(revision=revision(self.path), **payload))

    def test_save_backups_and_preserves_settings(self):
        before = self.path.read_bytes()
        self.mutate('save', target={'kind': 'container', 'name': 'second', 'image': 'nginx:alpine'})
        config = json.loads(self.path.read_text())
        self.assertEqual(len(config['containers']), 2)
        self.assertFalse(config['automatic'])
        self.assertFalse(config['containers'][1]['enabled'])
        self.assertEqual(next(self.path.parent.glob('*.bak')).read_bytes(), before)

    def test_stale_revision_rejected_without_write(self):
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, 'cambió'):
            self.control.execute('remove', {'revision': 'outdated', 'id': 'container:web'})
        self.assertEqual(self.path.read_bytes(), before)

    def test_remove_only_unregisters(self):
        self.mutate('remove', id='container:web')
        self.assertEqual(self.control.config['containers'], [])
        self.assertFalse(self.client.mock_calls)

    def test_pending_recovery_prevents_config_mutations(self):
        self.state.data['transaction'] = {'pending': True}
        with self.assertRaisesRegex(ValueError, 'recuperación'):
            self.mutate('remove', id='container:web')

    def test_unknown_and_duplicate_targets_rejected(self):
        with self.assertRaisesRegex(ValueError, 'no encontrado'):
            self.mutate('save', id='container:missing', target={})
        with self.assertRaisesRegex(ValueError, 'Ya existe'):
            self.mutate('save', target={'kind': 'container', 'name': 'web', 'image': 'nginx:alpine'})

    def test_manual_update_requires_confirmation_and_only_selected_target(self):
        for action in ('update', 'retry', 'recover'):
            with self.subTest(action=action), self.assertRaises(ValueError):
                self.control.execute(action, {'id': 'container:web'})
        self.control.execute('retry', {'id': 'container:web', 'confirm': True})
        args = self.checker.call_args.args
        self.assertTrue(args[4])
        self.assertEqual(args[1]['containers'][0]['name'], 'web')
        self.assertEqual(args[1]['compose_projects'], [])

    def test_recover_does_not_start_new_updates(self):
        self.control.execute('recover', {'confirm': True})
        config = self.checker.call_args.args[1]
        self.assertEqual(config['containers'], [])
        self.assertEqual(config['compose_projects'], [])

    def test_queue_reports_completion_and_accepts_overlap(self):
        job = self.control.submit('check', {'id': 'container:web'})
        second = self.control.submit('update', {})
        self.assertEqual(self.control.job(second)['status'], 'queued')
        with patch.object(self.control, 'check', return_value={'message': 'Checked'}):
            self.control.tick()
        self.assertEqual(self.control.last_job['id'], job)
        self.assertEqual(self.control.last_job['status'], 'done')
        self.assertIsNone(self.control.busy)

    def test_failure_drops_stale_check_and_does_not_leak_sdk_message(self):
        self.control.checked['container:web'] = {'status': 'available'}
        self.control.submit('check', {'id': 'container:web'})
        with patch.object(self.control, 'check', side_effect=RuntimeError('secret=credential')):
            self.control.tick()
        self.assertNotIn('credential', self.control.last_job['error'])
        self.assertNotIn('container:web', self.control.checked)

    def test_paused_automatic_skips_updates_but_recovers_pending(self):
        self.control.next_check = 0
        self.control.tick()
        self.checker.assert_not_called()
        self.state.data['transaction'] = {'pending': True}
        self.control.next_check = 0
        self.control.tick()
        self.assertEqual(self.checker.call_args.args[1]['containers'], [])

    def test_disabled_container_is_not_pulled(self):
        config = dict(self.control.config, containers=[{'name': 'web', 'enabled': False}])
        monitor.check_once(self.client, config, self.state)
        self.client.images.pull.assert_not_called()

    def test_settings_type_and_range_validation(self):
        for invalid in (True, 0, 86401, '60'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.mutate('settings', interval=invalid, health_timeout=120, stop_timeout=20, automatic=False)

    def test_snapshot_does_not_expose_docker_env(self):
        container = self.client.containers.get.return_value
        container.attrs = {'Config': {'Env': ['PASSWORD=supersecret']}, 'State': {'Status': 'running', 'Health': {'Status': 'healthy'}}}
        container.image.id = 'sha256:123'
        container.image.attrs = {'Config': {'Labels': {}}}
        self.control.refresh()
        self.assertNotIn('supersecret', json.dumps(self.control.snapshot()))

    def test_discover_filters_secrets_profiles_and_missing_healthchecks(self):
        target = dict(kind='compose', name='sample', project_name='sample', directory=str(self.path.parent.resolve()), file='compose.yaml', env_file='.env', version_variable='VERSION', compatibility='schema1')
        (self.path.parent / '.env').write_text('VERSION=1.0.0\nPASSWORD=supersecret\n')
        model = {'services': {
            'backend': {'image': 'ghcr.io/test/backend:1.0.0', 'environment': {'PASSWORD': 'supersecret'}, 'healthcheck': {'test': ['CMD', 'true']}},
            'migration': {'image': 'ghcr.io/test/backend:1.0.0', 'profiles': ['tools'], 'healthcheck': {'test': ['CMD', 'true']}},
            'plain': {'image': 'nginx:alpine'}}}
        with patch('web_control.compose.compose_model', return_value=model):
            result = self.control.discover(target)
        self.assertEqual([s['eligible'] for s in result['services']], [True, False, False])
        self.assertNotIn('supersecret', json.dumps(result))


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.control = MagicMock(token='session-token')
        self.control.snapshot.return_value = {'projects': []}
        self.control.submit.return_value = 'job'
        self.server = serve(self.control, 0)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path, headers=None, body=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        result = response.status, response.read(), response.getheaders()
        connection.close()
        return result

    def test_state_and_docs(self):
        code, body, headers = self.request('GET', '/api/state')
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)['token'], 'session-token')
        self.assertIn(('Cache-Control', 'no-store'), headers)
        self.assertEqual(self.request('GET', '/docs.html')[0], 200)

    def test_rejects_rebinding_traversal_and_credential_files(self):
        self.assertEqual(self.request('GET', '/api/state', {'Host': 'evil.example'})[0], 403)
        for path in ('/../hestia.json', '/.env', '/state/state.json'):
            self.assertEqual(self.request('GET', path)[0], 404)

    def test_csrf_and_valid_job(self):
        headers = {'Content-Type': 'application/json'}
        self.assertEqual(self.request('POST', '/api/actions/check', headers, '{}')[0], 403)
        headers['X-Hestia-Token'] = 'session-token'
        headers['Origin'] = 'https://evil.example'
        self.assertEqual(self.request('POST', '/api/actions/check', headers, '{}')[0], 403)
        del headers['Origin']
        self.assertEqual(self.request('POST', '/api/actions/check', headers, '{}')[0], 202)
        self.control.submit.assert_called_once_with('check', {})

    def test_json_limits(self):
        headers = {'Content-Type': 'application/json', 'X-Hestia-Token': 'session-token'}
        self.assertEqual(self.request('POST', '/api/actions/check', headers, '[]')[0], 409)
        self.assertEqual(self.request('POST', '/api/actions/check', headers, 'x'*131073)[0], 413)


if __name__ == '__main__':
    unittest.main()
