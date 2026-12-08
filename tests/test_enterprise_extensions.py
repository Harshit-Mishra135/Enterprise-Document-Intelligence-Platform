import unittest
from runtime_secrets import _parse_secret_payload
from database import _PGConnection


class RuntimeSecretTests(unittest.TestCase):
    def test_allow_list_only_and_key_normalisation(self):
        result = _parse_secret_payload('{"secret_key":"abc", "DATABASE_URL":"postgresql://db", "UNSAFE_EXTRA":"do-not-load"}')
        self.assertEqual(result, {"SECRET_KEY":"abc", "DATABASE_URL":"postgresql://db"})

    def test_reject_non_object_payload(self):
        with self.assertRaises(RuntimeError):
            _parse_secret_payload('["not", "an", "object"]')

    def test_reject_empty_secret_values(self):
        with self.assertRaises(RuntimeError):
            _parse_secret_payload('{"SECRET_KEY":" "}')


class PostgresSqlCompatibilityTests(unittest.TestCase):
    def test_datetime_literal_becomes_text_expression(self):
        sql, run = _PGConnection._sql("DELETE FROM auth_failures WHERE created_at < datetime('now','-2 days')")
        self.assertTrue(run)
        self.assertIn("INTERVAL '-2 days'", sql)
        self.assertTrue(sql.endswith("::text)"))

    def test_datetime_parameter_becomes_text_expression(self):
        sql, run = _PGConnection._sql("SELECT COUNT(*) FROM auth_failures WHERE created_at >= datetime('now',?)")
        self.assertTrue(run)
        self.assertIn("(%s::interval)", sql)
        self.assertTrue(sql.endswith("::text)"))


if __name__ == '__main__':
    unittest.main()
