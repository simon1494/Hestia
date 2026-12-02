import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import compose_updates as compose
import monitor


class ComposeTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.target = {"name": "test", "project_name": "test-project", "directory": str(self.root),
                       "file": "compose.json", "env_file": ".env", "version_variable": "VERSION",
                       "compatibility": "schema-1", "services": {"backend": "ghcr.io/test/backend:latest", "frontend": "ghcr.io/test/frontend:latest"}}
        self.secret = "kept-private-password"
        (self.root / '.env').write_text('VERSION=1.0.0\nPASSWORD=' + self.secret + '\n', encoding='utf-8')
        (self.root / 'compose.json').write_text('{}')
        self.state = monitor.State(self.root/'state')
        self.client = MagicMock()
        self.old = {name: 'sha256:old-' + name for name in self.target['services']}
        self.new = {name: 'sha256:new-' + name for name in self.target['services']}
        self.containers = {name: MagicMock() for name in self.old}
        for name, container in self.containers.items():
            container.image.id = self.old[name]
            container.attrs = {'State': {'Running': True, 'Health': {'Status': 'healthy'}}}
        def model(target, version=None):
            return {'services': {name: {'image': repo.rsplit(':', 1)[0]+':'+(version or '1.0.0'), 'healthcheck': {'test': ['CMD','true']}} for name,repo in target['services'].items()}}
        self.model = model

    def patch_update(self):
        patches = [patch.object(compose, 'containers_for', return_value=self.containers),
                   patch.object(compose, 'compose_model', side_effect=self.model),
                   patch.object(compose, 'release_images', return_value=('1.0.1', self.new))]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def apply(self, target, images, *args):
        for name, image in images.items():
            self.containers[name].image.id = image

    def check(self, **kwargs):
        return compose.check_target(self.client, self.target, self.state, 10, 2, **kwargs)

    def test_update_commits_only_after_all_services_are_healthy(self):
        self.patch_update()
        with patch.object(compose, 'apply_images', side_effect=self.apply) as apply:
            self.check()
        apply.assert_called_once()
        self.assertEqual(compose.current_version(self.target), '1.0.1')
        self.assertIn(self.secret, (self.root/'.env').read_text())
        self.assertNotIn(self.secret, self.state.path.read_text())
        self.assertIsNone(self.state.data['compose_transaction'])

    def test_failure_restores_both_images_and_old_version(self):
        self.patch_update()
        def apply(target, images, *args):
            self.apply(target, images)
            if images == self.new:
                raise compose.ComposeError('new service failed')
        with patch.object(compose, 'apply_images', side_effect=apply) as call:
            with self.assertRaisesRegex(compose.ComposeError, 'new service'):
                self.check()
        self.assertEqual(call.call_count, 2)
        compose.healthy(self.containers, self.old)
        self.assertEqual(compose.current_version(self.target), '1.0.0')
        self.assertEqual(self.state.data['failed_compose']['test'], self.new)
        with patch.object(compose, 'apply_images') as apply:
            with self.assertRaisesRegex(compose.ComposeError, 'previously'):
                self.check()
            apply.assert_not_called()

    def test_dry_run_leaves_project_and_state_untouched(self):
        self.patch_update()
        with patch.object(compose, 'apply_images') as apply:
            self.check(dry_run=True)
        apply.assert_not_called()
        self.assertEqual(compose.current_version(self.target), '1.0.0')
        self.assertFalse(self.state.path.exists())

    def test_recovers_after_interruption_without_storing_secrets(self):
        self.patch_update()
        def crash(target, images, *args):
            self.apply(target, images)
            raise SystemExit('interrupted')
        with patch.object(compose, 'apply_images', side_effect=crash):
            with self.assertRaises(SystemExit):
                self.check()
        restored = monitor.State(self.state.directory)
        with patch.object(compose, 'apply_images', side_effect=self.apply):
            compose.recover(self.client, restored, 10, 2)
        compose.healthy(self.containers, self.old)
        self.assertIsNone(restored.data['compose_transaction'])
        self.assertNotIn(self.secret, restored.path.read_text())

    def test_failed_rollback_keeps_pending_journal(self):
        self.patch_update()
        with patch.object(compose, 'apply_images', side_effect=compose.ComposeError('broken')):
            with self.assertRaises(compose.ComposeError):
                self.check()
        self.assertIsNotNone(self.state.data['compose_transaction'])
        config = {'containers': [], 'compose_projects': [self.target], 'health_timeout': 10, 'stop_timeout': 2}
        with self.assertRaisesRegex(monitor.UpdateError, 'Pending Compose'):
            monitor.check_once(self.client, config, self.state, dry_run=True)

    def test_external_configuration_change_blocks_recovery(self):
        self.patch_update()
        def change(*args):
            (self.root/'compose.json').write_text('{"changed":true}')
            raise RuntimeError('changed')
        with patch.object(compose, 'apply_images', side_effect=change):
            with self.assertRaisesRegex(compose.ComposeError, 'changed'):
                self.check()
        self.assertIsNotNone(self.state.data['compose_transaction'])

    def test_stopped_service_is_not_restarted(self):
        self.patch_update()
        self.containers['frontend'].attrs['State']['Running'] = False
        with patch.object(compose, 'apply_images') as apply:
            with self.assertRaisesRegex(compose.ComposeError, 'healthy'):
                self.check()
            apply.assert_not_called()

    def test_config_hash_ignores_only_managed_version(self):
        before = compose.config_hash(self.target)
        compose.save_version(self.target, '1.0.1')
        self.assertEqual(compose.config_hash(self.target), before)
        with (self.root/'.env').open('a') as stream:
            stream.write('OTHER=change\n')
        self.assertNotEqual(compose.config_hash(self.target), before)

    def test_invalid_or_duplicate_versions_rejected(self):
        for content in ('VERSION=latest', 'VERSION=1.0.0\nVERSION=2.0.0', 'MISSING=1'):
            with self.subTest(content=content):
                (self.root/'.env').write_text(content)
                with self.assertRaises(compose.ComposeError):
                    compose.current_version(self.target)

    def test_config_can_contain_only_compose_and_preserves_containers(self):
        path = self.root/'hestia.json'
        path.write_text(json.dumps({'compose_projects': [self.target]}))
        self.assertEqual(monitor.load_config(path)['containers'], [])
        for changes in ({'directory': 'relative'}, {'env_file': '../outside'}, {'services': {}}, {'version_variable': 'BAD;VALUE'}):
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    compose.validate_targets([{**self.target, **changes}])
        with self.assertRaises(ValueError):
            compose.validate_targets([self.target, self.target])

    def test_release_checks_matching_version_revision_schema_and_immutable_tag(self):
        def image(version='1.0.1', revision='abc', schema='schema-1', identifier='sha256:new'):
            result = MagicMock()
            result.id = identifier
            result.attrs = {'Config': {'Labels': {'org.opencontainers.image.version':version, 'org.opencontainers.image.revision':revision, 'io.hestia.compatibility':schema}}}
            return result
        for pair in ([image(),image(version='1.0.2')], [image(),image(revision='other')], [image(),image(schema='schema-2')], [image(version='latest'), image(version='latest')], [image(), image(), image(identifier='sha256:wrong')]):
            self.client.images.pull.side_effect = pair
            with self.assertRaises(compose.ComposeError):
                compose.release_images(self.client, self.target)
        self.client.images.pull.side_effect = [image(),image(),image(),image()]
        self.assertEqual(compose.release_images(self.client, self.target)[0], '1.0.1')

    def test_cli_redacts_failures_and_does_not_enable_profiles(self):
        with patch.object(compose.shutil,'which',return_value='/usr/bin/docker'), patch.object(compose.subprocess,'run') as run:
            run.return_value = subprocess.CompletedProcess([], 1, self.secret, self.secret)
            with self.assertRaises(compose.ComposeError) as error:
                compose.run_compose(self.target, ['up'], 10, version='1.0.1')
            self.assertNotIn(self.secret,str(error.exception))
            self.assertEqual(run.call_args.kwargs['env']['VERSION'],'1.0.1')
            self.assertNotIn('COMPOSE_PROFILES',run.call_args.kwargs['env'])
            run.side_effect = subprocess.TimeoutExpired('docker',10,stderr=self.secret)
            with self.assertRaises(compose.ComposeError) as error:
                compose.run_compose(self.target, ['up'], 10)
            self.assertNotIn(self.secret,str(error.exception))

    def test_profiles_healthcheck_anonymous_volumes_rejected(self):
        for change in ({'profiles':['tools']},{'healthcheck':{}},{'volumes':[{'type':'volume'}]},{'image':'unrelated:1.0.0'}):
            model = self.model(self.target)
            model['services']['backend'].update(change)
            with self.assertRaises(compose.ComposeError):
                compose.validate_model(self.target,model,'1.0.0')

    def test_monitor_dispatches_compose_without_changing_standalone_path(self):
        config={'containers':[],'compose_projects':[self.target],'health_timeout':10,'stop_timeout':2}
        with patch.object(compose,'check_target') as check:
            self.assertTrue(monitor.check_once(self.client,config,self.state))
            check.assert_called_once()
        with patch.object(compose,'check_target',side_effect=compose.ComposeError('no update')):
            with self.assertLogs('hestia',level='ERROR'):
                self.assertFalse(monitor.check_once(self.client,config,self.state))


if __name__ == '__main__':
    unittest.main()
