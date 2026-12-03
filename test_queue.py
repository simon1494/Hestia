"""Queue concurrency and HTTP regression tests without changing live projects."""
from copy import deepcopy
import json
import threading
import unittest
from unittest.mock import patch

import test_web
from web_control import revision


class QueueTests(unittest.TestCase):
    setUp = test_web.ControlTests.setUp

    def test_accept_and_cancel_during_automatic_check_then_fifo(self):
        entered, finish = threading.Event(), threading.Event()
        self.control.config['automatic'] = True
        self.path.write_text(json.dumps(self.control.config))
        def checker(*args):
            entered.set()
            if not finish.wait(5):
                raise RuntimeError('Test timed out')
            return True
        self.control.checker = checker
        self.control.next_check = 0
        with patch.object(self.control, 'refresh'):
            thread = threading.Thread(target=self.control.tick)
            thread.start()
            try:
                self.assertTrue(entered.wait(3))
                first = self.control.submit('check', {'id': 'container:web'})
                cancelled = self.control.submit('check', {'id': 'container:web'})
                last = self.control.submit('check', {'id': 'container:web'})
                self.assertEqual(self.control.busy['action'], 'automatic')
                self.assertEqual(self.control.job(first)['status'], 'queued')
                self.control.cancel(cancelled)
                self.assertEqual(self.control.job(cancelled)['status'], 'cancelled')
            finally:
                finish.set()
                thread.join(5)
            with patch.object(self.control, 'check', return_value={'message': 'ok'}) as check:
                self.control.tick()
                self.assertEqual(self.control.job(first)['status'], 'done')
                self.assertEqual(self.control.job(last)['status'], 'queued')
                self.control.tick()
                self.assertEqual(check.call_count, 2)
                self.assertEqual(self.control.job(last)['status'], 'done')
                self.assertEqual(self.control.job(first)['status'], 'done')

    def test_stale_queued_config_fails_without_overwriting_or_stopping_queue(self):
        payload = {'revision': revision(self.path), 'interval': 90, 'health_timeout': 120, 'stop_timeout': 20, 'automatic': False}
        first = self.control.submit('settings', payload)
        payload['interval'] = 120
        second = self.control.submit('settings', payload)
        third = self.control.submit('check', {'id': 'container:web'})
        with patch.object(self.control, 'refresh'), patch.object(self.control, 'check', return_value={}):
            for _ in range(3): self.control.tick()
        self.assertEqual(self.control.job(first)['status'], 'done')
        self.assertEqual(self.control.config['interval'], 90)
        self.assertEqual(self.control.job(second)['status'], 'error')
        self.assertIn('cambió', self.control.job(second)['error'])
        self.assertEqual(self.control.job(third)['status'], 'done')

    def test_running_cannot_cancel_and_reentrant_tick_does_nothing(self):
        job = self.control.submit('check', {})
        def check(_):
            with self.assertRaises(ValueError): self.control.cancel(job)
            self.control.tick()
            return {}
        with patch.object(self.control, 'check', side_effect=check), patch.object(self.control, 'refresh'):
            self.control.tick()
        self.assertEqual(self.control.job(job)['status'], 'done')

    def test_malformed_target_is_rejected_before_reaching_monitor(self):
        for identifier in ([], {}, 1, True):
            with self.assertRaises(ValueError):
                self.control.submit('check', {'id': identifier})
        self.assertFalse(self.control.queue)
        self.assertFalse(self.control.jobs)

    def test_capacity_history_bound_and_no_pending_eviction(self):
        ids = [self.control.submit('check', {}) for _ in range(32)]
        with self.assertRaisesRegex(ValueError, 'completa'): self.control.submit('check', {})
        for job in ids: self.control.cancel(job)
        for _ in range(150): self.control.cancel(self.control.submit('check', {}))
        self.assertLessEqual(len(self.control.jobs), 128)
        self.assertEqual(len(self.control.queue), 0)
        self.assertIsNone(self.control.job('missing'))

    def test_project_changed_while_waiting_requires_new_confirmation(self):
        job = self.control.submit('update', {'id': 'container:web', 'confirm': True})
        config = deepcopy(self.control.config)
        config['containers'][0]['image'] = 'nginx:stable'
        self.path.write_text(json.dumps(config))
        with patch.object(self.control, 'refresh'): self.control.tick()
        self.assertEqual(self.control.job(job)['status'], 'error')
        self.checker.assert_not_called()

    def test_new_release_while_waiting_requires_review(self):
        job = self.control.submit('update', {'id': 'container:web', 'confirm': True, 'expected_version': '1.2.0'})
        with patch.object(self.control, 'refresh'), patch.object(self.control, 'check', return_value={'status': 'available', 'version': '1.3.0'}):
            self.control.tick()
        self.assertEqual(self.control.job(job)['status'], 'error')
        self.checker.assert_not_called()

    def test_recovery_blocks_queued_actions_until_explicit_recovery(self):
        self.state.data['transaction'] = {'pending': True}
        job = self.control.submit('check', {})
        with patch.object(self.control, 'refresh'): self.control.tick()
        self.assertEqual(self.control.job(job)['status'], 'error')
        self.assertIn('recuperación', self.control.job(job)['error'])
        self.assertTrue(self.state.data['transaction'])


class QueueHTTPTests(unittest.TestCase):
    setUp = test_web.HTTPTests.setUp
    request = test_web.HTTPTests.request

    def test_job_endpoint_and_cancel_require_session(self):
        self.control.job.return_value = {'id': 'test', 'status': 'queued'}
        code, body, _ = self.request('GET', '/api/jobs/test')
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)['status'], 'queued')
        self.control.job.return_value = None
        self.assertEqual(self.request('GET', '/api/jobs/missing')[0], 404)
        self.assertEqual(self.request('POST', '/api/jobs/test/cancel', {'Content-Type': 'application/json'}, '{}')[0], 403)
        self.control.cancel.return_value = {'status': 'cancelled'}
        headers = {'Content-Type': 'application/json', 'X-Hestia-Token': 'session-token'}
        self.assertEqual(self.request('POST', '/api/jobs/test/cancel', headers, '{}')[0], 200)
        self.control.cancel.assert_called_once_with('test')
        self.control.cancel.side_effect = ValueError('Already started')
        self.assertEqual(self.request('POST', '/api/jobs/test/cancel', headers, '{}')[0], 409)

    def test_release_endpoint(self):
        self.control.release.return_value = {'status': 'available', 'body': '<script>not executed</script>'}
        self.assertEqual(self.request('GET', '/api/releases?project=container:web&version=1.2.0')[0], 200)
        self.control.release.assert_called_once_with('container:web', '1.2.0')
        self.control.release.side_effect = ValueError('No repository')
        self.assertEqual(self.request('GET', '/api/releases')[0], 409)
