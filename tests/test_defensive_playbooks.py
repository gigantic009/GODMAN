import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.defensive_playbooks import (
    CorpusEntry, corpus_policy, hash_test_corpus, list_playbooks,
    search_playbooks, validate_corpus_entry,
)


class DefensivePlaybookTests(unittest.TestCase):
    def test_builtin_playbooks_have_provenance_and_safe_validation(self):
        entries = list_playbooks()
        self.assertGreaterEqual(len(entries), 6)
        for entry in entries:
            self.assertTrue(entry["playbook_id"])
            self.assertTrue(entry["references"])
            self.assertTrue(entry["safe_validation"])
            self.assertTrue(entry["remediation"])

    def test_search_is_offline_and_relevant(self):
        results = search_playbooks("SSRF redirect")
        self.assertTrue(results)
        self.assertTrue(any("SSRF" in result["title"] for result in results))
        self.assertEqual(search_playbooks(""), [])
        self.assertLessEqual(len(search_playbooks("web", limit=100)), 20)

    def test_search_rejects_invalid_query_and_limit_types(self):
        for query in (None, [], {}):
            with self.subTest(query=query):
                with self.assertRaises(TypeError):
                    search_playbooks(query)
        for limit in (True, "5", 1.5, None):
            with self.subTest(limit=limit):
                with self.assertRaises(TypeError):
                    search_playbooks("web", limit=limit)
        for limit in (0, -1, 21, 100):
            with self.subTest(limit=limit):
                self.assertLessEqual(len(search_playbooks("web", limit=limit)), 20)

    def test_search_rejects_excessive_query_length_and_term_count(self):
        with self.assertRaises(ValueError):
            search_playbooks("x" * 4097)
        with self.assertRaises(ValueError):
            search_playbooks(" ".join(f"term{i}" for i in range(65)))
        self.assertTrue(search_playbooks("SSRF redirect"))

    def test_valid_corpus_metadata(self):
        entry = CorpusEntry(
            name="synthetic-inputs.txt", category="input-validation",
            source="local:fixture-suite", sha256="a" * 64, size_bytes=100,
            allowed_use="local-fixture-only", reviewed=True,
        )
        result = validate_corpus_entry(entry)
        self.assertTrue(result["valid"])
        self.assertEqual(result["execution"], "never")
        self.assertEqual(result["network_activity"], "never")

    def test_rejects_unapproved_category_and_unsafe_use(self):
        entry = CorpusEntry(
            name="passwords.txt", category="credential-attack",
            source="https://example.test/list", sha256="a" * 64, size_bytes=100,
            allowed_use="credential-stuffing",
        )
        result = validate_corpus_entry(entry)
        self.assertFalse(result["valid"])
        self.assertGreaterEqual(len(result["errors"]), 2)

    def test_rejects_path_names_invalid_hash_and_oversize(self):
        entry = CorpusEntry(
            name="../outside.txt", category="fuzz-seed",
            source="local:fixture", sha256="not-a-hash", size_bytes=5 * 1024 * 1024 + 1,
            allowed_use="offline-parser-tests",
        )
        result = validate_corpus_entry(entry)
        self.assertFalse(result["valid"])
        self.assertGreaterEqual(len(result["errors"]), 3)

    def test_hash_is_deterministic_and_size_bounded(self):
        self.assertEqual(hash_test_corpus(b"hello"),
                         "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        with self.assertRaises(ValueError):
            hash_test_corpus(b"x" * (5 * 1024 * 1024 + 1))

    def test_policy_excludes_network_and_payload_execution(self):
        policy = corpus_policy()
        self.assertEqual(policy["network_targets"], "not supported")
        self.assertEqual(policy["payload_execution"], "not supported")
        self.assertNotIn("credential-attack", policy["allowed_categories"])

    def test_rejects_malformed_runtime_types_without_crashing(self):
        valid = dict(
            name="fixture.txt", category="input-validation",
            source="local:fixture", sha256="a" * 64, size_bytes=10,
            allowed_use="local-fixture-only", reviewed=True,
        )
        malformed = [
            {"name": []}, {"category": []}, {"source": None},
            {"sha256": {}}, {"allowed_use": []}, {"reviewed": "yes"},
            {"size_bytes": True},
        ]
        for change in malformed:
            values = dict(valid)
            values.update(change)
            with self.subTest(change=change):
                result = validate_corpus_entry(CorpusEntry(**values))
                self.assertFalse(result["valid"])
                self.assertTrue(result["errors"])

    def test_rejects_non_record_and_non_bytes_hash_input(self):
        self.assertFalse(validate_corpus_entry({})["valid"])
        for value in (None, "text", bytearray(b"x")):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(TypeError):
                    hash_test_corpus(value)



if __name__ == "__main__":
    unittest.main()
