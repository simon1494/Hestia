import json
from pathlib import Path
import tempfile
import unittest

from configure_presupuestador import configure


class ConfigurationTests(unittest.TestCase):
    def test_preserves_existing_targets_interval_and_makes_backup(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'compose.production.yaml').write_text('services: {}')
            (root/'.env.production').write_text('PRESUPUESTADOR_VERSION=1.0.1')
            path = root/'hestia.json'
            original = {'interval':20, 'containers':[{'name':'zeta-ka-prueba','image':'example:latest'}]}
            path.write_text(json.dumps(original))
            self.assertTrue(configure(path,root))
            result = json.loads(path.read_text())
            self.assertEqual(result['containers'],original['containers'])
            self.assertEqual(result['interval'],20)
            backups = list(root.glob('hestia.json.*.bak'))
            self.assertEqual(len(backups),1)
            self.assertEqual(json.loads(backups[0].read_text()),original)
            self.assertFalse(configure(path,root))
            self.assertEqual(len(list(root.glob('hestia.json.*.bak'))),1)
            result['compose_projects'][0]['compatibility']='different'
            path.write_text(json.dumps(result))
            with self.assertRaisesRegex(ValueError,'different'):
                configure(path,root)
            self.assertEqual(json.loads(path.read_text()),result)

    def test_missing_deployment_does_not_change_configuration(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root/'hestia.json'
            path.write_text('{}')
            with self.assertRaisesRegex(ValueError,'Missing'):
                configure(path,root)
            self.assertEqual(path.read_text(),'{}')


if __name__ == '__main__':
    unittest.main()
