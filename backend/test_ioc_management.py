import unittest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth import get_current_user, require_cert
from app.database import Base, get_db
from app.main import app
from app.models import User


class IOCManagementTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.session = sessionmaker(bind=self.engine)()
        self.user = User(id=1, name='Analyst', email='analyst@example.org', password_hash='x', role='CERT', is_cert=True)
        self.session.add(self.user)
        self.session.commit()
        app.dependency_overrides[get_db] = lambda: self.session
        app.dependency_overrides[require_cert] = lambda: self.user
        app.dependency_overrides[get_current_user] = lambda: self.user
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()
        self.session.close()
        self.engine.dispose()

    def test_report_search_and_check(self):
        row = {'kind': 'domain', 'value': 'Example.org', 'severity': 'high', 'threat_type': 'analyst report'}
        self.assertEqual(self.client.post('/api/iocs', json=row).status_code, 201)
        result = self.client.post('/api/iocs/check', json={'kind': 'domain', 'value': 'example.org'}).json()
        self.assertEqual(len(result['matches']), 1)
        self.assertIn('not verified', result['note'])
        self.assertEqual(len(self.client.get('/api/iocs', params={'q': 'Example', 'severity': 'high'}).json()), 1)
        self.assertEqual(self.client.get('/api/iocs/stats').json()['by_kind'], {'domain': 1})
        self.assertEqual(self.client.post('/api/iocs/bulk', json={'items': [{'kind': 'domain', 'value': 'unknown.org'}]}).json()[0]['matches'], [])

    def test_url_path_is_case_sensitive(self):
        self.client.post('/api/iocs', json={'kind': 'url', 'value': 'https://example.org/A'})
        result = self.client.post('/api/iocs/check', json={'kind': 'url', 'value': 'https://example.org/a'}).json()
        self.assertEqual(result['matches'], [])

    def test_validation_and_detection(self):
        self.assertEqual(self.client.post('/api/iocs', json={'kind': 'domain', 'value': '  '}).status_code, 400)
        self.assertEqual(self.client.post('/api/iocs/bulk', json={'items': []}).status_code, 422)
        result = self.client.post('/api/detection/analyze', json={'mode': 'emails', 'text': 'Please verify your student account'}).json()
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        self.assertIn('not a trained multimodal model', result['note'])

    def test_ioc_routes_require_cert(self):
        app.dependency_overrides.pop(require_cert)
        app.dependency_overrides[get_current_user] = lambda: User(id=2, name='User', email='u@example.org', role='USER', is_cert=False, is_admin=False)
        self.assertEqual(self.client.get('/api/iocs').status_code, 403)


if __name__ == '__main__':
    unittest.main()
