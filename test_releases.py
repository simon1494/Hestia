import json
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

from release_notes import NoRedirect, ReleaseNotes, repository_from_source
import test_web


class ReleaseTests(unittest.TestCase):
    def test_source_allowlist(self):
        self.assertEqual(repository_from_source('https://github.com/simon1494/Hestia.git'), 'simon1494/Hestia')
        for source in ('http://github.com/u/r', 'https://evil.test/u/r', 'https://github.com.evil.test/u/r', 'https://github.com/u/r/../../a', 'https://github.com/u/r?token=x', None):
            self.assertIsNone(repository_from_source(source))

    @patch('release_notes.build_opener')
    def test_cache_token_and_untrusted_markup_remains_text(self, opener):
        data = {'tag_name': 'v1.2.0', 'body': '<script>unsafe()</script>', 'name': 'Release 1.2.0'}
        opener.return_value.open.return_value.__enter__.return_value.read.return_value = json.dumps(data).encode()
        notes = ReleaseNotes()
        with patch.dict('os.environ', {'HESTIA_GITHUB_TOKEN': 'private-test-token'}, clear=True):
            first = notes.get('owner/repo', '1.2.0')
            self.assertEqual(first['status'], 'available')
            self.assertEqual(first['body'], data['body'])
            first['body'] = 'changed'
            self.assertEqual(notes.get('owner/repo', '1.2.0')['body'], data['body'])
        opener.return_value.open.assert_called_once()
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, 'https://api.github.com/repos/owner/repo/releases/tags/v1.2.0')
        self.assertEqual(request.get_header('Authorization'), 'Bearer private-test-token')
        self.assertNotIn('private-test-token', str(notes.cache))
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, '', {}, 'https://evil.test'))

    @patch('release_notes.build_opener')
    def test_network_and_access_errors_do_not_raise_or_expose_credentials(self, opener):
        for code in (401, 403, 404, 429, 500):
            opener.return_value.open.side_effect = HTTPError('https://api.github.com', code, 'secret', {}, None)
            result = ReleaseNotes().get('owner/repo', '1.0.0')
            self.assertEqual(result['status'], 'unavailable')
            self.assertNotIn('secret', str(result))
        opener.return_value.open.side_effect = TimeoutError('private credential')
        self.assertEqual(ReleaseNotes().get('owner/repo', '1.0.0')['status'], 'unavailable')

    @patch('release_notes.build_opener')
    def test_invalid_requests_and_oversize_or_wrong_release(self, opener):
        notes = ReleaseNotes()
        for repo, version in (('bad/../repo', '1.0.0'), ('owner/repo', '../../a'), ('owner/repo', 'latest')):
            with self.assertRaises(ValueError): notes.get(repo, version)
        opener.assert_not_called()
        for body in (b'x' * (1024 * 1024 + 1), b'{}', b'{"tag_name":"v2.0.0"}', b'{"tag_name":"v1.0.0","draft":true}'):
            opener.return_value.open.return_value.__enter__.return_value.read.return_value = body
            self.assertEqual(ReleaseNotes().get('owner/repo', '1.0.0')['status'], 'unavailable')


class ProjectReleaseTests(unittest.TestCase):
    setUp = test_web.ControlTests.setUp

    def test_only_installed_or_checked_version_is_allowed(self):
        self.control.projects = [{'id': 'container:web', 'services': [{'version': '1.0.0', 'repository': 'owner/repo'}]}]
        with patch.object(self.control.releases, 'get', return_value={'status': 'available'}) as get:
            self.control.release('container:web', '1.0.0')
            get.assert_called_once_with('owner/repo', '1.0.0')
            with self.assertRaises(ValueError): self.control.release('container:web', '9.0.0')
            with self.assertRaises(ValueError): self.control.release('unknown', '1.0.0')
            self.control.checked['container:web'] = {'version': '2.0.0', 'repository': 'owner/repo'}
            self.control.release('container:web', '2.0.0')
            self.assertEqual(get.call_count, 2)
