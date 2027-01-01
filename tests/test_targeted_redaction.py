import json
import unittest
from pathlib import Path

from authrail._expanded_redaction import VERSIONS_V3
from authrail._targeted_redaction import VERSIONS
from authrail.guard import registered_handlers
from authrail.types import AuthRailError


class TargetedRedactionTests(unittest.TestCase):
    def test_pinned_targeted_redaction_preserves_surrounding_text(self):
        cases = json.loads(
            (Path(__file__).parent / "fixtures/targeted-redaction-v2.json").read_text()
        )
        self._check_redaction(cases, "v2", VERSIONS)

    def test_expanded_targeted_redaction_preserves_surrounding_text(self):
        cases = json.loads(
            (Path(__file__).parent / "fixtures/expanded-redaction-v3.json").read_text()
        )
        cases.append(
            {
                "text": "Before sk_test_" + "c" * 24 + " after",
                "mask": 1,
                "expected": "Before [REDACTED] after",
            }
        )
        self._check_redaction(cases, "v3", VERSIONS_V3)

    def _check_redaction(self, cases, version, versions):
        handlers = registered_handlers(None)
        checked = set()
        for item in cases:
            key = f"authrail_redact_text_{version}_{item['mask']}"
            handler = handlers[(key, versions[key], "sanitize")]
            self.assertEqual(handler.process(item["text"]), item["expected"])
            if key not in checked:
                with self.assertRaises(AuthRailError):
                    registered_handlers([handler])
                checked.add(key)
