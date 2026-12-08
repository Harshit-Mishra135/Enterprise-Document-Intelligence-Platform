import os
import tempfile
import unittest
from pathlib import Path

from cryptography.fernet import Fernet
import database
from domain_intelligence import classify_domain, classify_query_intent, find_negation_markers, verify_answer_evidence
from evaluation import evaluate_retrieval, ndcg_at_k
from ingestion import recursive_chunk_text
import rag_engine
from rag_engine import _bm25_scores, build_messages, get_chunk_evidence, retrieve_chunks
from privacy import redact_sensitive_text


class ChunkingTests(unittest.TestCase):
    def test_overlap_and_page_metadata(self):
        chunks = recursive_chunk_text([{"page_number": 3, "text": "one two three four five six seven eight"}], chunk_size=4, chunk_overlap=1)
        self.assertEqual(chunks[0]["page_number"], 3)
        self.assertEqual(chunks[0]["text"], "one two three four")
        self.assertEqual(chunks[1]["text"], "four five six seven")

    def test_invalid_overlap_rejected(self):
        with self.assertRaises(ValueError):
            recursive_chunk_text([], chunk_size=4, chunk_overlap=4)


class DomainTests(unittest.TestCase):
    def test_domain_detection(self):
        self.assertEqual(classify_domain("What was the company's revenue and EBITDA?"), "finance")
        self.assertEqual(classify_domain("Summarize the clinical guideline for diabetes."), "healthcare")

    def test_intent_and_negation(self):
        self.assertEqual(classify_query_intent("Compare 2024 and 2025 revenue", "finance"), "comparison")
        markers = find_negation_markers("The patient denies chest pain and has no fever.")
        self.assertIn("denies", markers)
        self.assertIn("no", markers)

    def test_evidence_check_flags_unseen_number(self):
        result = verify_answer_evidence("Revenue was 100 million.", [{"text": "The report states revenue was 90 million."}], "finance")
        self.assertIn("100", result["unsupported_numeric_tokens"])


class RetrievalTests(unittest.TestCase):
    def test_bm25_prefers_matching_document(self):
        scores = _bm25_scores("annual revenue", ["annual revenue increased", "patient history and diagnosis"])
        self.assertGreater(scores[0], scores[1])

    def test_retrieval_preserves_coverage_and_requires_authorized_scope(self):
        class FakeCollection:
            rows = [
                ("a_p1_c0", "Annual report revenue was 120 crore.", {"source":"annual.pdf", "page":1, "document_id":"a", "domain":"general", "chunk_index":0}, 0.10),
                ("b_p2_c0", "Audit report revenue was 118 crore.", {"source":"audit.pdf", "page":2, "document_id":"b", "domain":"general", "chunk_index":0}, 0.20),
                ("c_p3_c0", "Management note revenue was 121 crore.", {"source":"management.pdf", "page":3, "document_id":"c", "domain":"general", "chunk_index":0}, 0.25),
            ]
            def count(self): return len(self.rows)
            def query(self, **kwargs):
                return {"documents":[[r[1] for r in self.rows]], "metadatas":[[r[2] for r in self.rows]], "ids":[[r[0] for r in self.rows]], "distances":[[r[3] for r in self.rows]]}
            def get(self, **kwargs):
                return {"documents":[r[1] for r in self.rows], "metadatas":[r[2] for r in self.rows], "ids":[r[0] for r in self.rows]}
        original_collection, original_checked, original_reranker = rag_engine.get_collection, rag_engine._reranker_checked, rag_engine._reranker
        try:
            rag_engine.get_collection = lambda: FakeCollection()
            rag_engine._reranker_checked, rag_engine._reranker = True, None
            self.assertEqual(retrieve_chunks("revenue", top_k=1, domain="general"), [])
            results = retrieve_chunks("revenue", top_k=1, domain="general", allowed_doc_ids=["a", "b", "c"])
            self.assertEqual({item["metadata"]["source"] for item in results}, {"annual.pdf", "audit.pdf", "management.pdf"})
            restricted = retrieve_chunks("revenue", top_k=3, domain="general", allowed_doc_ids=["a"])
            self.assertTrue(all(x["metadata"]["document_id"] == "a" for x in restricted))
        finally:
            rag_engine.get_collection, rag_engine._reranker_checked, rag_engine._reranker = original_collection, original_checked, original_reranker


    def test_page_lookup_does_not_widen_scoped_request_to_filename(self):
        class FakeCollection:
            def __init__(self): self.calls=[]
            def get(self, **kwargs):
                self.calls.append(kwargs)
                return {"documents": [], "metadatas": [], "ids": []}
        fake=FakeCollection(); original=rag_engine.get_collection
        try:
            rag_engine.get_collection=lambda:fake
            self.assertEqual(rag_engine.get_page_chunks("same-name.pdf",1,"doc-owned-by-user"),[])
            self.assertEqual(len(fake.calls),1)
            self.assertEqual(fake.calls[0]["where"]["$and"][-1],{"document_id":"doc-owned-by-user"})
        finally:
            rag_engine.get_collection=original

    def test_delete_vectors_never_falls_back_to_filename(self):
        class FakeCollection:
            def __init__(self): self.calls=[]
            def delete(self, **kwargs): self.calls.append(kwargs)
        fake=FakeCollection(); original=rag_engine.get_collection
        try:
            rag_engine.get_collection=lambda:fake
            rag_engine.delete_document_vectors("tenant-doc-id","shared-filename.pdf")
            self.assertEqual(fake.calls,[{"where":{"document_id":"tenant-doc-id"}}])
        finally:
            rag_engine.get_collection=original

    def test_cited_chunk_returns_page_context_and_exact_evidence(self):
        class FakeCollection:
            rows = [("d_p1_c0", "Policy states retention is seven years.", {"source":"policy.pdf", "page":1, "document_id":"d", "chunk_index":0}),
                    ("d_p1_c1", "seven years. The review must occur annually.", {"source":"policy.pdf", "page":1, "document_id":"d", "chunk_index":1})]
            def get(self, ids=None, **kwargs):
                rows = [r for r in self.rows if not ids or r[0] in ids]
                return {"ids":[r[0] for r in rows], "documents":[r[1] for r in rows], "metadatas":[r[2] for r in rows]}
        original = rag_engine.get_collection
        try:
            rag_engine.get_collection = lambda: FakeCollection()
            result = get_chunk_evidence("d_p1_c0")
            self.assertIn("Policy states retention is seven years.", result["page_text"])
            self.assertEqual(result["evidence_text"], "Policy states retention is seven years.")
        finally:
            rag_engine.get_collection = original

    def test_metrics(self):
        result = evaluate_retrieval(["a", "b", "c"], {"b", "c"}, k=2)
        self.assertEqual(result["recall@2"], 0.5)
        self.assertEqual(result["precision@2"], 0.5)
        self.assertEqual(result["mrr"], 0.5)
        self.assertGreaterEqual(ndcg_at_k(["b"], {"b": 1}, 1), 0.99)

    def test_prompt_contains_citations_and_untrusted_evidence_boundary(self):
        contexts = [{"citation_id":"C1", "source":"annual_report.pdf", "page":4, "chunk_id":"d1_p4_c0", "text":"Revenue was 100 crore.", "version":"2025"}]
        messages = build_messages("Compare revenue.", contexts, "finance", "comparison", 0.1)
        prompt = "\n".join(x["content"] for x in messages)
        self.assertIn("[C1]", prompt)
        self.assertIn("UNTRUSTED", prompt.upper())


class LLMPrivacyTests(unittest.TestCase):
    def test_external_llm_is_blocked_without_explicit_data_processing_approval(self):
        old=os.environ.get("LLM_DATA_PROCESSING_APPROVED")
        try:
            os.environ["LLM_DATA_PROCESSING_APPROVED"]="false"
            with self.assertRaisesRegex(RuntimeError,"External LLM transmission is blocked"):
                rag_engine.get_llm_client()
        finally:
            if old is None:os.environ.pop("LLM_DATA_PROCESSING_APPROVED",None)
            else:os.environ["LLM_DATA_PROCESSING_APPROVED"]=old

    def test_local_llm_endpoint_does_not_require_external_provider_approval(self):
        old_approval=os.environ.get("LLM_DATA_PROCESSING_APPROVED")
        old_url=os.environ.get("GROQ_BASE_URL")
        old_key=os.environ.get("GROQ_API_KEY")
        try:
            os.environ["LLM_DATA_PROCESSING_APPROVED"]="false"
            os.environ["GROQ_BASE_URL"]="http://127.0.0.1:8000/v1"
            os.environ.pop("GROQ_API_KEY",None)
            try:
                rag_engine.get_llm_client()
            except RuntimeError as exc:
                self.assertNotIn("External LLM transmission is blocked",str(exc))
            except ModuleNotFoundError as exc:
                self.assertEqual(exc.name,"openai")
        finally:
            for key,value in (("LLM_DATA_PROCESSING_APPROVED",old_approval),("GROQ_BASE_URL",old_url),("GROQ_API_KEY",old_key)):
                if value is None:os.environ.pop(key,None)
                else:os.environ[key]=value


class PrivacyTests(unittest.TestCase):
    def test_redaction_masks_labelled_ids_but_preserves_financial_amounts(self):
        text="Aadhaar: 2345 6789 0123; reported assets 1234567890123; email analyst@example.test"
        result=redact_sensitive_text(text)
        self.assertIn("[REDACTED_ID_NUMBER]",result)
        self.assertIn("1234567890123",result)
        self.assertIn("[REDACTED_EMAIL]",result)

    def test_redacts_labelled_medical_and_financial_identifiers(self):
        text="MRN: AB1234567; Bank Account No: 123456789012; DOB: 01/02/1980"
        result=redact_sensitive_text(text)
        self.assertIn("[REDACTED_MEDICAL_ID]",result)
        self.assertIn("[REDACTED_ACCOUNT_NUMBER]",result)
        self.assertIn("[REDACTED_DATE_OF_BIRTH]",result)


class LLMPrivacyTests(unittest.TestCase):
    def test_external_llm_is_blocked_without_explicit_data_processing_approval(self):
        old=os.environ.get("LLM_DATA_PROCESSING_APPROVED")
        try:
            os.environ["LLM_DATA_PROCESSING_APPROVED"]="false"
            with self.assertRaisesRegex(RuntimeError,"External LLM transmission is blocked"):
                rag_engine.get_llm_client()
        finally:
            if old is None:os.environ.pop("LLM_DATA_PROCESSING_APPROVED",None)
            else:os.environ["LLM_DATA_PROCESSING_APPROVED"]=old

    def test_local_llm_endpoint_does_not_require_external_provider_approval(self):
        old_approval=os.environ.get("LLM_DATA_PROCESSING_APPROVED")
        old_url=os.environ.get("GROQ_BASE_URL")
        old_key=os.environ.get("GROQ_API_KEY")
        try:
            os.environ["LLM_DATA_PROCESSING_APPROVED"]="false"
            os.environ["GROQ_BASE_URL"]="http://127.0.0.1:8000/v1"
            os.environ.pop("GROQ_API_KEY",None)
            try:
                rag_engine.get_llm_client()
            except RuntimeError as exc:
                self.assertNotIn("External LLM transmission is blocked",str(exc))
            except ModuleNotFoundError as exc:
                self.assertEqual(exc.name,"openai")
        finally:
            for key,value in (("LLM_DATA_PROCESSING_APPROVED",old_approval),("GROQ_BASE_URL",old_url),("GROQ_API_KEY",old_key)):
                if value is None:os.environ.pop(key,None)
                else:os.environ[key]=value


class PrivacyTests(unittest.TestCase):
    def test_redaction_masks_labelled_ids_but_preserves_financial_amounts(self):
        text="Aadhaar: 2345 6789 0123; reported assets 1234567890123; email analyst@example.test"
        result=redact_sensitive_text(text)
        self.assertIn("[REDACTED_ID_NUMBER]",result)
        self.assertIn("1234567890123",result)
        self.assertIn("[REDACTED_EMAIL]",result)

    def test_redacts_labelled_medical_and_financial_identifiers(self):
        text="MRN: AB1234567; Bank Account No: 123456789012; DOB: 01/02/1980"
        result=redact_sensitive_text(text)
        self.assertIn("[REDACTED_MEDICAL_ID]",result)
        self.assertIn("[REDACTED_ACCOUNT_NUMBER]",result)
        self.assertIn("[REDACTED_DATE_OF_BIRTH]",result)


class DatabaseSecurityTests(unittest.TestCase):
    def setUp(self):
        self._old_path = database.DB_PATH
        self._old_key = os.environ.get("DATA_ENCRYPTION_KEY")
        self._tmp = tempfile.TemporaryDirectory()
        database.DB_PATH = Path(self._tmp.name) / "test.db"
        os.environ["DATA_ENCRYPTION_KEY"] = Fernet.generate_key().decode()
        database.init_db()

    def tearDown(self):
        database.DB_PATH = self._old_path
        if self._old_key is None: os.environ.pop("DATA_ENCRYPTION_KEY", None)
        else: os.environ["DATA_ENCRYPTION_KEY"] = self._old_key
        self._tmp.cleanup()

    def test_ingestion_events_store_only_outcomes_not_document_content(self):
        database.log_ingestion_event(tenant_id="tenant-I", user_id="user-I", domain="finance", status="indexed",
                                     file_size_bytes=2048, page_count=3, chunk_count=5)
        database.log_ingestion_event(tenant_id="tenant-I", user_id="user-I", domain="finance", status="failed")
        with database.connection() as conn:
            rows=conn.execute("SELECT status,file_size_bytes,page_count,chunk_count FROM ingestion_events WHERE tenant_id=? ORDER BY id",("tenant-I",)).fetchall()
        self.assertEqual([r["status"] for r in rows],["indexed","failed"])
        self.assertEqual(rows[0]["page_count"],3)
        self.assertNotIn("filename",rows[0].keys())
        with self.assertRaises(ValueError):
            database.log_ingestion_event(tenant_id="tenant-I",user_id="user-I",domain="finance",status="bad")

    def test_tenant_domain_private_acl_and_session_isolation(self):
        tenant_a, tenant_b = "tenant-A", "tenant-B"
        admin = database.create_user("admin@example.test", "VeryStrong!Password12", "admin", tenant_a)
        finance = database.create_user("finance@example.test", "VeryStrong!Password12", "finance_analyst", tenant_a)
        clinician = database.create_user("doctor@example.test", "VeryStrong!Password12", "clinician", tenant_a)
        auditor = database.create_user("audit@example.test", "VeryStrong!Password12", "auditor", tenant_a)
        other_tenant = database.create_user("other@example.test", "VeryStrong!Password12", "admin", tenant_b)
        def add_doc(doc_id, domain, access="Tenant", owner=None, tenant=tenant_a):
            database.save_document_record(doc_id=doc_id, filename=doc_id+".pdf", file_path="/private/"+doc_id, file_hash=doc_id,
                file_size_bytes=100, page_count=1, chunk_count=1, domain=domain, document_type="other", version="1",
                access_level=access, owner_user_id=owner or admin["id"], tenant_id=tenant)
        add_doc("finance-doc", "finance")
        add_doc("health-doc", "healthcare")
        add_doc("private-doc", "finance", "Private", finance["id"])
        add_doc("foreign-doc", "finance", tenant=tenant_b, owner=other_tenant["id"])
        self.assertEqual({d["id"] for d in database.get_documents_for_user(finance["id"], tenant_a, "finance_analyst")}, {"finance-doc", "private-doc"})
        self.assertEqual({d["id"] for d in database.get_documents_for_user(clinician["id"], tenant_a, "clinician")}, {"health-doc"})
        self.assertEqual({d["id"] for d in database.get_documents_for_user(auditor["id"], tenant_a, "auditor")}, {"finance-doc", "health-doc"})
        database.grant_document_access("private-doc", auditor["id"], "read")
        self.assertIn("private-doc", {d["id"] for d in database.get_documents_for_user(auditor["id"], tenant_a, "auditor")})
        self.assertTrue(database.revoke_document_access("private-doc", auditor["id"]))
        self.assertNotIn("private-doc", {d["id"] for d in database.get_documents_for_user(auditor["id"], tenant_a, "auditor")})
        self.assertEqual(database.get_documents_for_user(other_tenant["id"], tenant_b, "admin")[0]["id"], "foreign-doc")
        database.create_session("session-finance", "Research", "Researcher", tenant_a, finance["id"])
        self.assertIsNotNone(database.get_session("session-finance", tenant_a, finance["id"]))
        self.assertIsNone(database.get_session("session-finance", tenant_a, clinician["id"]))

    def test_auth_failure_and_rate_limit_identifiers_are_hashed(self):
        database.record_auth_failure("private@example.test", "192.0.2.44")
        self.assertTrue(database.auth_is_locked("private@example.test", "192.0.2.44", limit=1))
        database.allow_rate("login:192.0.2.44", 2, 60)
        with database.connection() as conn:
            failure=conn.execute("SELECT email,ip_address FROM auth_failures LIMIT 1").fetchone()
            bucket=conn.execute("SELECT bucket_key FROM rate_limit_events LIMIT 1").fetchone()[0]
        self.assertNotIn("private@example.test",failure["email"])
        self.assertNotIn("192.0.2.44",failure["ip_address"])
        self.assertNotIn("192.0.2.44",bucket)

    def test_mfa_recovery_codes_are_hashed_one_time_and_revoked_on_reset(self):
        user=database.create_user("recovery@example.test","Strong!Password12345","admin","tenant-MFA")
        codes=["A1B2C3D4E5F60708", "1020304050607080"]
        database.replace_mfa_recovery_codes(user["id"],user["tenant_id"],codes)
        self.assertEqual(database.count_mfa_recovery_codes(user["id"],user["tenant_id"]),2)
        with database.connection() as conn:
            stored=conn.execute("SELECT code_hash FROM mfa_recovery_codes WHERE user_id=?",(user["id"],)).fetchall()
        self.assertNotIn(codes[0],{row["code_hash"] for row in stored})
        self.assertTrue(database.consume_mfa_recovery_code(user["id"],user["tenant_id"],codes[0]))
        self.assertFalse(database.consume_mfa_recovery_code(user["id"],user["tenant_id"],codes[0]))
        self.assertEqual(database.count_mfa_recovery_codes(user["id"],user["tenant_id"]),1)
        database.set_user_mfa_secret(user["id"],"JBSWY3DPEHPK3PXP")
        self.assertEqual(database.count_mfa_recovery_codes(user["id"],user["tenant_id"]),0)
        database.enable_user_mfa(user["id"])
        database.replace_mfa_recovery_codes(user["id"],user["tenant_id"],codes)
        self.assertTrue(database.reset_user_mfa(user["id"],user["tenant_id"]))
        self.assertEqual(database.count_mfa_recovery_codes(user["id"],user["tenant_id"]),0)

    def test_password_rotation_and_mfa_reset(self):
        user=database.create_user("rotate@example.test","Original!Password123","admin","tenant-R")
        record=database.get_user(user["id"])
        self.assertTrue(database.verify_user_password(record,"Original!Password123"))
        database.update_user_password(user["id"],"Updated!Password456")
        record=database.get_user(user["id"])
        self.assertFalse(database.verify_user_password(record,"Original!Password123"))
        self.assertTrue(database.verify_user_password(record,"Updated!Password456"))
        database.set_user_mfa_secret(user["id"],"JBSWY3DPEHPK3PXP")
        database.enable_user_mfa(user["id"])
        self.assertTrue(database.get_user(user["id"])["mfa_enabled"])
        self.assertTrue(database.reset_user_mfa(user["id"],"tenant-R"))
        reset=database.get_user(user["id"])
        self.assertFalse(reset["mfa_enabled"])
        self.assertIsNone(reset["mfa_secret"])

    def test_server_side_sessions_are_bound_to_user_csrf_and_revocable(self):
        import time
        user = database.create_user("session@example.test", "VeryStrong!Password12", "admin", "tenant-S")
        token, csrf = "random-long-session-token", "random-csrf-token"
        expiry = int(time.time()) + 600
        database.create_auth_session(token, csrf, user["id"], user["tenant_id"], expiry)
        self.assertTrue(database.validate_and_touch_auth_session(token, csrf, user["id"], user["tenant_id"], expiry))
        self.assertFalse(database.validate_and_touch_auth_session(token, "wrong-csrf", user["id"], user["tenant_id"], expiry))
        self.assertFalse(database.validate_and_touch_auth_session(token, csrf, user["id"], "another-tenant", expiry))
        database.revoke_auth_session(token)
        self.assertFalse(database.validate_and_touch_auth_session(token, csrf, user["id"], user["tenant_id"], expiry))

    def test_encrypted_message_fields_are_stored_encrypted_and_decrypted_on_read(self):
        user = database.create_user("owner@example.test", "VeryStrong!Password12", "admin", "tenant-X")
        database.create_session("s1", "Research", "Researcher", "tenant-X", user["id"])
        database.save_message("s1", "user", "Confidential record 123", [{"source":"private.pdf"}], None)
        with database.connection() as conn:
            row = conn.execute("SELECT content,sources FROM messages WHERE session_id='s1'").fetchone()
            self.assertTrue(row["content"].startswith("enc:v1:"))
            self.assertNotIn("Confidential record", row["content"])
        messages = database.get_messages("s1", "tenant-X", user["id"])
        self.assertEqual(messages[0]["content"], "Confidential record 123")
        self.assertEqual(messages[0]["sources"], [{"source":"private.pdf"}])


if __name__ == "__main__":
    unittest.main()
