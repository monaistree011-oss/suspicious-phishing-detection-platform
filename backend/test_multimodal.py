import json
import os
import unittest
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from app.auth import get_current_user
from app.main import app
from app.models import User
from app.routers.multimodal import MAX_IMAGE
from app.routers.multimodal import provider_key


class MultimodalTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {'OPENAI_API_KEY': 'not-a-real-key', 'OPENROUTER_API_KEY': '', 'GROQ_API_KEY': '', 'GEMINI_API_KEY': '', 'OLLAMA_ENABLED': 'false'})
        self.env.start()
        self.dotenv = patch('app.routers.multimodal.dotenv_values', return_value={})
        self.dotenv.start()
        app.dependency_overrides[get_current_user] = lambda: User(id=1, name='Analyst', email='test@example.org', role='USER')
        self.client = TestClient(app)

    def tearDown(self):
        self.env.stop()
        self.dotenv.stop()
        app.dependency_overrides.clear()

    def test_provider_status_never_exposes_key(self):
        with patch('app.routers.multimodal.ph5.status', return_value={'text': False, 'url': False, 'image': False}):
            body = self.client.get('/api/multimodal/providers').json()
        self.assertNotIn('not-a-real-key', json.dumps(body))
        entries = {p['id']: p for p in body['providers']}
        self.assertTrue(entries['openai']['configured'])
        self.assertFalse(entries['huggingface']['configured'])
        self.assertFalse(entries['openrouter']['configured'])

    def test_new_key_in_dotenv_is_available_without_restart(self):
        self.dotenv.stop()
        with patch('app.routers.multimodal.dotenv_values', return_value={'GEMINI_API_KEY': 'file-key'}):
            self.assertEqual(provider_key('gemini'), 'file-key')
            with patch.dict(os.environ, {'GEMINI_API_KEY': 'server-key'}):
                self.assertEqual(provider_key('gemini'), 'server-key')
        self.dotenv.start()

    def test_reject_unconfigured_and_bad_images_before_network(self):
        fields = {'provider': 'openrouter', 'model': 'test', 'mode': 'text', 'query': 'hello'}
        self.assertEqual(self.client.post('/api/multimodal/analyze', data=fields).status_code, 503)
        fields.update(provider='openai', model='gpt-4o-mini', mode='images')
        self.assertEqual(self.client.post('/api/multimodal/analyze', data=fields, files={'file': ('x.png', b'not image', 'image/png')}).status_code, 400)
        self.assertEqual(self.client.post('/api/multimodal/analyze', data=fields, files={'file': ('x.png', b'x' * (MAX_IMAGE + 1), 'image/png')}).status_code, 413)
        fields['model'] = 'not-a-listed-vision-model'
        self.assertEqual(self.client.post('/api/multimodal/analyze', data=fields, files={'file': ('x.png', b'123', 'image/png')}).status_code, 400)

    def test_success_and_upstream_failures(self):
        captured = []
        def handler(request):
            captured.append(request)
            return httpx.Response(200, json={'choices': [{'message': {'content': json.dumps({'verdict': 'INCONCLUSIVE', 'summary': 'Insufficient evidence', 'signals': [], 'recommendations': ['Verify sender'], 'limitations': []})}}]})
        real_client = httpx.AsyncClient
        factory = lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs)
        with patch('app.routers.multimodal.httpx.AsyncClient', side_effect=factory):
            response = self.client.post('/api/multimodal/analyze', data={'provider': 'openai', 'model': 'gpt-4o-mini', 'mode': 'emails', 'query': 'Verify account'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['verdict'], 'INCONCLUSIVE')
        self.assertEqual(str(captured[0].url), 'https://api.openai.com/v1/chat/completions')
        self.assertNotIn('not-a-real-key', response.text)
        def fail(_request): raise httpx.ConnectError('private detail')
        factory = lambda **kwargs: real_client(transport=httpx.MockTransport(fail), **kwargs)
        with patch('app.routers.multimodal.httpx.AsyncClient', side_effect=factory):
            response = self.client.post('/api/multimodal/analyze', data={'provider': 'openai', 'model': 'gpt-4o-mini', 'mode': 'text', 'query': 'hello'})
        self.assertEqual(response.status_code, 502)
        self.assertNotIn('private detail', response.text)

    def test_timeout_and_malformed_result(self):
        real_client = httpx.AsyncClient
        def timeout(request): raise httpx.ReadTimeout('timeout', request=request)
        with patch('app.routers.multimodal.httpx.AsyncClient', side_effect=lambda **kwargs: real_client(transport=httpx.MockTransport(timeout), **kwargs)):
            self.assertEqual(self.client.post('/api/multimodal/analyze', data={'provider': 'openai', 'model': 'gpt-4o-mini', 'mode': 'text', 'query': 'x'}).status_code, 504)
        def invalid(_request): return httpx.Response(200, json={'choices': [{'message': {'content': 'malformed'}}]})
        with patch('app.routers.multimodal.httpx.AsyncClient', side_effect=lambda **kwargs: real_client(transport=httpx.MockTransport(invalid), **kwargs)):
            self.assertEqual(self.client.post('/api/multimodal/analyze', data={'provider': 'openai', 'model': 'gpt-4o-mini', 'mode': 'text', 'query': 'x'}).status_code, 502)

    def test_chat_image_goes_only_to_selected_provider(self):
        captured = []
        real_client = httpx.AsyncClient
        def reply(request):
            captured.append(request)
            return httpx.Response(200, json={'choices': [{'message': {'content': json.dumps({'verdict': 'SUSPICIOUS', 'summary': 'Review the image', 'signals': [], 'recommendations': [], 'limitations': []})}}]})
        with patch('app.routers.multimodal.httpx.AsyncClient', side_effect=lambda **kwargs: real_client(transport=httpx.MockTransport(reply), **kwargs)):
            response = self.client.post('/api/multimodal/analyze', data={'provider': 'openai', 'model': 'gpt-4o-mini', 'mode': 'chat', 'query': 'Review'}, files={'file': ('x.png', b'\x89PNG\r\n\x1a\nexample', 'image/png')})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].url.host, 'api.openai.com')
        self.assertIn('data:image/png;base64,', captured[0].content.decode())

    def test_requires_authentication(self):
        app.dependency_overrides.clear()
        self.assertEqual(self.client.get('/api/multimodal/providers').status_code, 401)

    def test_ph5_model_signal_and_unavailable_model(self):
        fields = {'provider': 'huggingface', 'model': 'ph5-multimodal', 'mode': 'urls', 'query': 'https://example.org'}
        with patch('app.routers.multimodal.ph5.status', return_value={'text': False, 'url': True, 'image': False}), patch('app.routers.multimodal.ph5.classify_text', return_value={'benign': 0.8, 'phishing': 0.1, 'malware': 0.1}):
            response = self.client.post('/api/multimodal/analyze', data=fields)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['verdict'], 'INCONCLUSIVE')
        with patch('app.routers.multimodal.ph5.status', return_value={'text': False, 'url': True, 'image': False}), patch('app.routers.multimodal.ph5.classify_text', side_effect=RuntimeError('unavailable')):
            self.assertEqual(self.client.post('/api/multimodal/analyze', data=fields).status_code, 503)

    def test_ai_reasoning_includes_separate_ph5_signal(self):
        real_client = httpx.AsyncClient
        def reply(_request):
            return httpx.Response(200, json={'choices': [{'message': {'content': json.dumps({'verdict': 'INCONCLUSIVE', 'summary': 'Review', 'signals': [], 'recommendations': [], 'limitations': []})}}]})
        with patch('app.routers.multimodal.ph5.status', return_value={'text': True, 'url': False, 'image': False}), patch('app.routers.multimodal.ph5.classify_text', return_value={'benign': .7, 'phishing': .3}), patch('app.routers.multimodal.httpx.AsyncClient', side_effect=lambda **kwargs: real_client(transport=httpx.MockTransport(reply), **kwargs)):
            result = self.client.post('/api/multimodal/analyze', data={'provider': 'openai', 'model': 'gpt-4o-mini', 'mode': 'sms', 'query': 'Hello'}).json()
        self.assertIn('PH5 text model', result['signals'][0])
        self.assertTrue(any('separate assessments' in s for s in result['limitations']))

if __name__ == '__main__': unittest.main()
