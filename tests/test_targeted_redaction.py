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
        handlers = registered_handlers(None)
        for item in cases:
            key = f"authrail_redact_text_v2_{item['mask']}"
            handler = handlers[(key, VERSIONS[key], "sanitize")]
            assert handler.process(item["text"]) == item["expected"]
            with self.assertRaises(AuthRailError):
                registered_handlers([handler])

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
        handlers = registered_handlers(None)
        for item in cases:
            key = f"authrail_redact_text_v3_{item['mask']}"
            handler = handlers[(key, VERSIONS_V3[key], "sanitize")]
            assert handler.process(item["text"]) == item["expected"]
            with self.assertRaises(AuthRailError):
                registered_handlers([handler])
