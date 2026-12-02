"""Model usage capture without network access or changing the response API."""

import sys
import unittest
from contextlib import contextmanager
from contextvars import Context
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from agent.llm import ask_json, ask_llm, capture_usage


class UsageTests(unittest.TestCase):
    @contextmanager
    def model(self, response):
        sdk = MagicMock()
        sdk.ChatOpenAI.return_value.invoke.return_value = response
        with patch.dict(sys.modules, {"langchain_openai": sdk}), \
                patch.dict("os.environ", {"OPENAI_API_KEY": "test-only"}):
            yield sdk

    def test_standard_usage_and_unchanged_request(self):
        usage = {"input_tokens": 100, "output_tokens": 5, "total_tokens": 105,
                 "input_token_details": {"cache_read": 64}}
        records = []
        with self.model(SimpleNamespace(content="answer", usage_metadata=usage)) as sdk:
            with capture_usage(records.append):
                self.assertEqual(ask_llm("rules", "question"), "answer")
            sdk.ChatOpenAI.return_value.invoke.assert_called_once_with(
                [("system", "rules"), ("human", "question")])
            self.assertNotIn("reasoning_effort", sdk.ChatOpenAI.call_args.kwargs)
        self.assertEqual(records[0]["cached_tokens"], 64)
        self.assertEqual(records[0]["input_tokens"], 100)
        self.assertEqual(records[0]["raw_usage_metadata"], usage)
        self.assertIsNone(records[0]["raw_token_usage"])

    def test_raw_fallback_and_explicit_zero(self):
        raw = {"prompt_tokens": 100, "completion_tokens": 5, "total_tokens": 105,
               "prompt_tokens_details": {"cached_tokens": 80}}
        response = SimpleNamespace(content="ok", usage_metadata={
            "input_tokens": 0, "input_token_details": {"cache_read": 0}},
            response_metadata={"token_usage": raw, "headers": {"secret": "hidden"}})
        records = []
        with self.model(response), capture_usage(records.append):
            ask_llm("", "")
        self.assertEqual(records[0]["input_tokens"], 0)
        self.assertEqual(records[0]["cached_tokens"], 0)
        self.assertEqual(records[0]["output_tokens"], 5)
        self.assertEqual(records[0]["total_tokens"], 105)
        self.assertEqual(records[0]["raw_token_usage"], raw)
        self.assertNotIn("headers", records[0])
        del response.usage_metadata
        with self.model(response), capture_usage(records.append):
            ask_llm("", "")
        self.assertEqual(records[-1]["cached_tokens"], 80)

    def test_explicit_reasoning_effort_is_forwarded(self):
        with self.model(SimpleNamespace(content="ok")) as sdk, \
                patch.dict("os.environ", {"IOT_AUDIT_REASONING_EFFORT": "high"}):
            ask_llm("", "")
            self.assertEqual(sdk.ChatOpenAI.call_args.kwargs["reasoning_effort"], "high")

    def test_missing_and_malformed_metadata_is_unknown(self):
        for response in [SimpleNamespace(content="ok"), MagicMock(content="ok"),
                         SimpleNamespace(content="ok", usage_metadata=[],
                                         response_metadata={"token_usage": []})]:
            records = []
            with self.model(response), capture_usage(records.append):
                ask_llm("", "")
            for key in ("input_tokens", "output_tokens", "total_tokens", "cached_tokens"):
                self.assertIsNone(records[0][key])

    def test_scope_restored_after_error_and_nested_capture(self):
        outer, inner = [], []
        with self.model(SimpleNamespace(content="ok")):
            with capture_usage(outer.append):
                ask_llm("", "")
                with self.assertRaises(ValueError):
                    with capture_usage(inner.append):
                        ask_llm("", "")
                        raise ValueError("exit")
                ask_llm("", "")
            ask_llm("", "")
        self.assertEqual(len(outer), 2)
        self.assertEqual(len(inner), 1)

    def test_invalid_json_still_records_successful_call(self):
        records = []
        with self.model(SimpleNamespace(content="invalid JSON", usage_metadata={
                "input_tokens": 12})), capture_usage(records.append):
            with self.assertRaisesRegex(RuntimeError, "invalid JSON"):
                ask_json("", "")
        self.assertEqual(records[0]["input_tokens"], 12)

    def test_independent_context_does_not_share_callback(self):
        records = []
        with self.model(SimpleNamespace(content="ok")), capture_usage(records.append):
            Context().run(ask_llm, "", "")
            self.assertEqual(records, [])
            ask_llm("", "")
        self.assertEqual(len(records), 1)


if __name__ == "__main__":
    unittest.main()
