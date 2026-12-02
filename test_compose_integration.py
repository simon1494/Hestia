"""Real Compose tests using isolated project names, images and a disposable volume."""
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch
import uuid

import docker
import compose_updates as compose
import monitor


@unittest.skipUnless(os.environ.get('HESTIA_DOCKER_TESTS') == '1', 'Docker tests are opt-in')
class ComposeIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = docker.from_env(timeout=120)
        cls.addClassCleanup(cls.client.close)
        cls.prefix = 'hestia-compose-test-' + uuid.uuid4().hex[:10]
        base = os.environ.get('HESTIA_COMPOSE_TEST_IMAGE', 'presupuestador-frontend:latest')
        cls.client.images.get(base)
        cls.images = {}
        for version in ('1.0.0', '1.0.1', '1.0.2'):
            for service in ('backend', 'frontend'):
                health = 'false' if version == '1.0.2' and service == 'frontend' else 'true'
                content = f'''FROM {base}
LABEL org.opencontainers.image.version={version} org.opencontainers.image.revision=revision-{version} io.hestia.compatibility=schema-1 io.hestia.test.component={service}
ENV TEST_HEALTH={health} BACKEND_UPSTREAM=127.0.0.1:80
'''
                image, _ = cls.client.images.build(fileobj=io.BytesIO(content.encode()), tag=f'{cls.prefix}/{service}:{version}', rm=True, pull=False)
                cls.images[(version, service)] = image
                cls.addClassCleanup(cls.client.images.remove, image.id, force=True)

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix=self.prefix)
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        project = self.prefix + '-' + uuid.uuid4().hex[:6]
        self.target = {'name': project, 'project_name': project, 'directory': str(self.root),
                       'file': 'compose.json', 'env_file': '.env', 'version_variable': 'TEST_VERSION',
                       'compatibility': 'schema-1',
                       'services': {s:f'{self.prefix}/{s}:latest' for s in ('backend','frontend')}}
        self.state = monitor.State(self.root/'state')
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0))
            self.port = listener.getsockname()[1]
        model = {'services':{}, 'volumes':{'data':{}}}
        for name in self.target['services']:
            model['services'][name] = {
                'image':f'{self.prefix}/{name}:${{TEST_VERSION}}',
                'environment':{'CUSTOM':'preserved'},
                'restart':'unless-stopped',
                'mem_limit':'128m',
                'healthcheck':{'test':['CMD-SHELL','$$TEST_HEALTH'],'interval':'1s','timeout':'1s','start_period':'1s','retries':1},
            }
        model['services']['backend']['volumes'] = ['data:/data']
        model['services']['frontend']['depends_on'] = {'backend':{'condition':'service_healthy'}}
        model['services']['frontend']['ports'] = [f'127.0.0.1:{self.port}:80']
        (self.root/'compose.json').write_text(json.dumps(model),encoding='utf-8')
        (self.root/'.env').write_text('TEST_VERSION=1.0.0\nPRIVATE=preserved\n',encoding='utf-8')
        self.addCleanup(lambda:compose.run_compose(self.target,['down','--volumes','--timeout','2'],60))
        compose.run_compose(self.target,['up','-d','--pull','never','--wait','--wait-timeout','30'],60)
        containers = compose.containers_for(self.client,self.target)
        result = containers['backend'].exec_run(['sh','-c','printf persisted > /data/check'])
        self.assertEqual(result.exit_code,0)
        # Use local channel tags instead of registry/network access in these tests.
        patcher = patch.object(docker.models.images.ImageCollection,'pull',autospec=True,
                               side_effect=lambda collection,reference:collection.get(reference))
        patcher.start()
        self.addCleanup(patcher.stop)

    def channel(self,version):
        for service in self.target['services']:
            self.images[(version,service)].tag(f'{self.prefix}/{service}',tag='latest')

    def verify(self,version):
        containers = compose.containers_for(self.client,self.target)
        compose.healthy(containers,{s:self.images[(version,s)].id for s in self.target['services']})
        self.assertEqual(containers['backend'].exec_run(['cat','/data/check']).output,b'persisted')
        frontend = containers['frontend']
        self.assertEqual(frontend.attrs['HostConfig']['PortBindings']['80/tcp'],[{'HostIp':'127.0.0.1','HostPort':str(self.port)}])
        self.assertEqual(frontend.attrs['HostConfig']['RestartPolicy']['Name'],'unless-stopped')
        self.assertEqual(frontend.attrs['HostConfig']['Memory'],128*1024*1024)
        self.assertIn('CUSTOM=preserved',frontend.attrs['Config']['Env'])
        self.assertIn('PRIVATE=preserved',(self.root/'.env').read_text())
        self.assertEqual(compose.current_version(self.target),version)

    def test_update_and_dry_run_preserve_ports_environment_and_volume(self):
        self.channel('1.0.1')
        compose.check_target(self.client,self.target,self.state,30,2,dry_run=True)
        self.verify('1.0.0')
        compose.check_target(self.client,self.target,self.state,30,2)
        self.verify('1.0.1')

    def test_unhealthy_frontend_restores_both_services(self):
        self.channel('1.0.2')
        with self.assertRaises(compose.ComposeError):
            compose.check_target(self.client,self.target,self.state,30,2)
        self.verify('1.0.0')
        self.assertIsNone(self.state.data['compose_transaction'])

    def test_interrupted_update_is_recovered_from_disk(self):
        self.channel('1.0.1')
        original = compose.apply_images
        def crash(*args,**kwargs):
            original(*args,**kwargs)
            raise SystemExit('simulated process interruption')
        with patch.object(compose,'apply_images',side_effect=crash):
            with self.assertRaises(SystemExit):
                compose.check_target(self.client,self.target,self.state,30,2)
        restored = monitor.State(self.state.directory)
        compose.recover(self.client,restored,30,2)
        self.verify('1.0.0')
        self.assertIsNone(restored.data['compose_transaction'])


if __name__ == '__main__':
    unittest.main()
