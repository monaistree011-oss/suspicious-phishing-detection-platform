import hashlib
import asyncio
import io
import unittest
from unittest.mock import patch
import httpx

from app.services.analyzers import AIMailAnalyzer, HashLookup, MailHeaderInspector, StaticFileInspector, UrlReputation, YaraRules, compute_final_verdict
from app.services.ioc_parser import parse_indicators


class SubmissionAnalysisTests(unittest.TestCase):
    def test_refanged_indicators_and_reserved_address(self):
        items, skipped = parse_indicators('hxxps://example[.]com/path 8.8.8.8 203.0.113.77')
        self.assertEqual([(item.kind, item.refanged) for item in items], [
            ('url', 'https://example.com/path'), ('ip', '8.8.8.8')])
        self.assertEqual(skipped, 1)

    def test_common_terms_are_not_proof_of_malware(self):
        self.assertNotEqual(AIMailAnalyzer().run({'subject': 'Payroll invoice update'}).verdict, 'malicious')
        self.assertNotEqual(YaraRules().run({'filename': 'report.xlsm'}).verdict, 'malicious')
        self.assertEqual(UrlReputation().run({'value': 'https://example.com/team'}).verdict, 'inconclusive')
        self.assertEqual(MailHeaderInspector().run({}).verdict, 'inconclusive')

    def test_hash_lookup_uses_real_hash(self):
        eicar = b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
        self.assertEqual(HashLookup().run({'value': hashlib.sha256(eicar).hexdigest()}).verdict, 'malicious')

    def test_hash_lookup_validates_and_does_not_flag_demo_hash(self):
        with patch('app.services.analyzers.settings') as config, patch('app.services.analyzers.dotenv_values', return_value={}):
            config.vt_api_key = ''
            self.assertEqual(HashLookup().run({'value': '../bad'}).status, 'ERROR')
            self.assertEqual(HashLookup().run({'value': '9f2b4c7a51e0d3c8a6b7f1e2d4c5a8b9'}).verdict, 'inconclusive')

    def test_hash_lookup_reports_virustotal_responses(self):
        digest = hashlib.sha256(b'ordinary example').hexdigest()
        def response(status, stats=None):
            return httpx.Response(status, json={'data': {'attributes': {'last_analysis_stats': stats}}})
        with patch('app.services.analyzers.settings') as config, patch('app.services.analyzers.httpx.get') as get:
            config.vt_api_key = 'test-only-key'
            get.return_value = response(200, {'malicious': 1, 'suspicious': 0})
            self.assertEqual(HashLookup().run({'value': digest}).verdict, 'suspicious')
            get.return_value = response(200, {'malicious': 0, 'suspicious': 0})
            self.assertEqual(HashLookup().run({'value': digest}).evidence['virustotal_status'], 'checked')
            self.assertEqual(HashLookup().run({'value': digest}).verdict, 'inconclusive')
            get.return_value = response(200, {'malicious': 0, 'suspicious': 0, 'harmless': 2, 'undetected': 40})
            self.assertEqual(HashLookup().run({'value': digest}).verdict, 'clean')
            get.return_value = response(404)
            self.assertEqual(HashLookup().run({'value': digest}).evidence['virustotal_status'], 'not_found')
            get.return_value = response(429)
            self.assertEqual(HashLookup().run({'value': digest}).status, 'ERROR')
            get.return_value = response(200, None)
            self.assertEqual(HashLookup().run({'value': digest}).status, 'ERROR')
            get.return_value = response(200, {'malicious': 0, 'undetected': 20})
            self.assertEqual(HashLookup().run({'value': digest}).status, 'ERROR')
            get.side_effect = httpx.ConnectError('test network failure')
            self.assertEqual(HashLookup().run({'value': digest}).status, 'ERROR')

    def test_hash_lookup_uses_key_added_to_env_after_startup(self):
        digest = hashlib.sha256(b'example').hexdigest()
        payload = {'data': {'attributes': {'last_analysis_stats': {'malicious': 0, 'suspicious': 0}}}}
        with patch('app.services.analyzers.settings') as config, patch('app.services.analyzers.dotenv_values', return_value={'VT_API_KEY': 'test-only-key'}), patch('app.services.analyzers.httpx.get', return_value=httpx.Response(200, json=payload)) as get:
            config.vt_api_key = ''
            result = HashLookup().run({'value': digest})
            self.assertEqual(result.evidence['virustotal_status'], 'checked')
            self.assertEqual(get.call_args.kwargs['headers']['x-apikey'], 'test-only-key')
            self.assertNotIn('test-only-key', str(result))

    def test_file_content_scanned_beyond_preview(self):
        content = b' ' * 5000 + StaticFileInspector.EICAR
        report = StaticFileInspector().run({'file_bytes': content})
        self.assertEqual(compute_final_verdict([report])[0], 'DANGEROUS')
        self.assertEqual(report.evidence['bytes_checked'], len(content))

    def test_real_yara_matches_test_signature_and_reports_no_match(self):
        hit = YaraRules().run({'file_bytes': b' ' * 5000 + StaticFileInspector.EICAR})
        self.assertEqual(hit.status, 'SUCCESS')
        self.assertEqual(hit.evidence['matched_rules'], ['EICAR_Test_File'])
        clean = YaraRules().run({'file_bytes': b'Ordinary report'})
        self.assertEqual(clean.status, 'SUCCESS')
        self.assertEqual(clean.verdict, 'inconclusive')
        self.assertEqual(clean.evidence['matched_rules'], [])

    def test_missing_yara_is_reported_as_unavailable(self):
        with patch('app.services.analyzers.HAS_YARA', False):
            result = YaraRules().run({'file_bytes': b'example'})
        self.assertEqual(result.status, 'UNAVAILABLE')

    def test_encoded_command_requires_review(self):
        report = StaticFileInspector().run({'file_bytes': b' ' * 5000 + b'powershell.exe -EncodedCommand QUJDREVGR0hJSktMTU5PUA=='})
        self.assertEqual(report.verdict, 'suspicious')

    def test_normal_or_missing_file_does_not_claim_safety(self):
        self.assertEqual(StaticFileInspector().run({'file_bytes': b'Ordinary report'}).verdict, 'inconclusive')
        self.assertEqual(StaticFileInspector().run({}).status, 'UNAVAILABLE')

    def test_uploaded_file_reaches_full_file_inspector(self):
        from fastapi import UploadFile
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy.pool import StaticPool
        from app.database import Base
        from app.models import User
        from app.routers.submissions import upload_submission

        engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
        Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine, expire_on_commit=False)
        db = sessions()
        try:
            user = User(name='Test', email='test@example.org', password_hash='unused')
            db.add(user)
            db.commit()
            payload = b' ' * 5000 + StaticFileInspector.EICAR
            upload = UploadFile(filename='sample.bin', file=io.BytesIO(payload))
            with patch('app.services.pipeline.SessionLocal', sessions), patch('app.services.analyzers.settings') as config, patch('app.services.analyzers.dotenv_values', return_value={}):
                config.vt_api_key = ''
                result = asyncio.run(upload_submission(file=upload, context='', user=user, db=db))
            self.assertEqual(result['verdict'], 'DANGEROUS')
            yara_report = next(r for r in result['reports'] if r['analyzer_name'] == 'YaraRules')
            self.assertEqual(yara_report['evidence']['matched_rules'], ['EICAR_Test_File'])
            self.assertNotIn(StaticFileInspector.EICAR.decode(), str(result))
            with patch('app.services.pipeline.SessionLocal', sessions), patch('app.services.analyzers.settings') as config, patch('app.services.analyzers.dotenv_values', return_value={}):
                config.vt_api_key = ''
                ordinary = asyncio.run(upload_submission(file=UploadFile(filename='notes.txt', file=io.BytesIO(b'Ordinary report')), context='', user=user, db=db))
                suspect = asyncio.run(upload_submission(file=UploadFile(filename='script.txt', file=io.BytesIO(b'powershell.exe -EncodedCommand QUJDREVGR0hJSktMTU5PUA==')), context='', user=user, db=db))
            self.assertEqual(ordinary['verdict'], 'SAFE')
            self.assertEqual(suspect['verdict'], 'SUSPICIOUS')
            self.assertEqual(len(ordinary['reports']), 4)
            stats = {'malicious': 0, 'suspicious': 0, 'harmless': 3, 'undetected': 40}
            vt_response = httpx.Response(200, json={'data': {'attributes': {'last_analysis_stats': stats}}})
            with patch('app.services.pipeline.SessionLocal', sessions), patch('app.services.analyzers.settings') as config, patch('app.services.analyzers.httpx.get', return_value=vt_response):
                config.vt_api_key = 'test-only-key'
                no_detections = asyncio.run(upload_submission(file=UploadFile(filename='clean.txt', file=io.BytesIO(b'Ordinary report')), context='', user=user, db=db))
                suspect_with_clean_hash = asyncio.run(upload_submission(file=UploadFile(filename='script.txt', file=io.BytesIO(b'powershell.exe -EncodedCommand QUJDREVGR0hJSktMTU5PUA==')), context='', user=user, db=db))
                with patch('app.services.analyzers.HAS_YARA', False):
                    unavailable_yara = asyncio.run(upload_submission(file=UploadFile(filename='unknown.txt', file=io.BytesIO(b'Ordinary report')), context='', user=user, db=db))
                with patch('app.services.analyzers.httpx.get', return_value=httpx.Response(404)):
                    not_found = asyncio.run(upload_submission(file=UploadFile(filename='new.txt', file=io.BytesIO(b'Ordinary report')), context='', user=user, db=db))
                with patch('app.services.analyzers.httpx.get', side_effect=httpx.ConnectError('offline')):
                    lookup_failed = asyncio.run(upload_submission(file=UploadFile(filename='offline.txt', file=io.BytesIO(b'Ordinary report')), context='', user=user, db=db))
            self.assertEqual(no_detections['verdict'], 'SAFE')
            self.assertEqual(suspect_with_clean_hash['verdict'], 'SUSPICIOUS')
            self.assertEqual(unavailable_yara['verdict'], 'INCONCLUSIVE')
            self.assertEqual(not_found['verdict'], 'SAFE')
            self.assertEqual(lookup_failed['verdict'], 'INCONCLUSIVE')
        finally:
            db.close()
            engine.dispose()

    def test_normal_college_mail_with_different_return_path(self):
        from app.services.analyzers import compute_final_verdict
        mail = {'from': 'student@college.edu', 'return_path': 'bounce@mailer.example',
                'subject': 'Action required: verify your account', 'body': 'Please review your student account.'}
        reports = [MailHeaderInspector().run(mail), AIMailAnalyzer().run(mail), YaraRules().run(mail)]
        self.assertEqual(compute_final_verdict(reports)[0], 'INCONCLUSIVE')

    def test_pdf_multipart_upload_over_http(self):
        from fastapi.testclient import TestClient
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy.pool import StaticPool
        from app.auth import get_current_user
        from app.database import Base, get_db
        from app.main import app
        from app.models import User

        engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
        Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine, expire_on_commit=False)
        with sessions() as db:
            db.add(User(id=1, name='Test', email='multipart@example.org', password_hash='unused'))
            db.commit()
        def test_db():
            db = sessions()
            try:
                yield db
            finally:
                db.close()
        app.dependency_overrides[get_db] = test_db
        app.dependency_overrides[get_current_user] = lambda: User(id=1, name='Test', email='multipart@example.org', password_hash='unused')
        try:
            with patch('app.services.pipeline.SessionLocal', sessions), patch('app.services.analyzers.settings') as config, patch('app.services.analyzers.dotenv_values', return_value={}):
                config.vt_api_key = ''
                with TestClient(app) as client:
                    response = client.post('/api/submissions/upload', files={'file': ('course.pdf', b'%PDF-1.4\n' + b'x' * 342000 + b'\n%%EOF', 'application/pdf')})
            self.assertEqual(response.status_code, 201)
            self.assertEqual(response.json()['status'], 'DONE')
            self.assertEqual(response.json()['artifact_display'], 'course.pdf')
        finally:
            app.dependency_overrides.clear()
            engine.dispose()

    def test_auth_failure_still_reported(self):
        result = MailHeaderInspector().run({'auth_results': 'spf=fail'})
        self.assertEqual(result.verdict, 'suspicious')
        with patch('app.services.analyzers.settings') as config, patch('app.services.analyzers.dotenv_values', return_value={}):
            config.vt_api_key = ''
            self.assertEqual(HashLookup().run({'value': hashlib.sha256(b'ordinary file').hexdigest()}).verdict, 'inconclusive')


if __name__ == '__main__':
    unittest.main()
