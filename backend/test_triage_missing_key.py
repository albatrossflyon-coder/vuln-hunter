"""Test that triage_finding handles missing finding keys gracefully.

This test was added to fix card 4990 fault: triage_finding crashes with
KeyError when a finding dict is missing 'message', 'rule_id', 'severity',
or 'snippet' keys.
"""

import sys
from pathlib import Path

# Ensure backend is importable
sys.path.insert(0, str(Path(__file__).parent))

import triage
import unittest.mock as mock


def _make_mock_client():
    """Return a mock LLM client."""
    return mock.MagicMock()


def _make_mock_triage_finding(llm_response_content="{\"explanation\":\"ok\",\"exploitability\":\"low\",\"suggested_fix\":\"none\"}"):
    """Return a mock triage_finding result given LLM response content."""
    with mock.patch.object(triage, '_llm_client', _make_mock_client):
        with mock.patch.object(triage, '_call_with_retry') as mock_retry:
            # Build a proper response object
            resp = mock.MagicMock()
            choice = mock.MagicMock()
            choice.message.content = llm_response_content
            resp.choices = [choice]
            mock_retry.return_value = resp


def test_triage_finding_missing_message():
    """triage_finding should not crash when finding is missing 'message' key.
    
    This is a real fault: the code uses finding['message'] without .get(),
    causing a KeyError when message is absent.
    """
    with mock.patch.object(triage, '_llm_client', _make_mock_client):
        with mock.patch.object(triage, '_call_with_retry') as mock_retry:
            resp = mock.MagicMock()
            choice = mock.MagicMock()
            choice.message.content = '{"explanation":"ok","exploitability":"low","suggested_fix":"none"}'
            resp.choices = [choice]
            mock_retry.return_value = resp

            # Finding WITHOUT 'message' key - this used to crash
            finding = {
                'rule_id': 'test.rule',
                'severity': 'WARNING',
                'snippet': 'x = input()',
                # 'message' is intentionally missing
            }

            result = triage.triage_finding(finding)
            # Verify the result is valid and doesn't crash
            assert 'exploitability' in result
            assert result['finding_type'] == 'rule_confirmed'
            print("PASS: triage_finding handles missing 'message' key")


def test_triage_finding_missing_snippet():
    """triage_finding should not crash when finding is missing 'snippet' key."""
    with mock.patch.object(triage, '_llm_client', _make_mock_client):
        with mock.patch.object(triage, '_call_with_retry') as mock_retry:
            resp = mock.MagicMock()
            choice = mock.MagicMock()
            choice.message.content = '{"explanation":"ok","exploitability":"low","suggested_fix":"none"}'
            resp.choices = [choice]
            mock_retry.return_value = resp

            # Finding WITHOUT 'snippet' key
            finding = {
                'rule_id': 'test.rule',
                'severity': 'WARNING',
                'message': 'test message',
                # 'snippet' is intentionally missing
            }

            result = triage.triage_finding(finding)
            assert 'exploitability' in result
            assert result['finding_type'] == 'rule_confirmed'
            print("PASS: triage_finding handles missing 'snippet' key")


def test_triage_finding_missing_rule_id():
    """triage_finding should not crash when finding is missing 'rule_id' key."""
    with mock.patch.object(triage, '_llm_client', _make_mock_client):
        with mock.patch.object(triage, '_call_with_retry') as mock_retry:
            resp = mock.MagicMock()
            choice = mock.MagicMock()
            choice.message.content = '{"explanation":"ok","exploitability":"low","suggested_fix":"none"}'
            resp.choices = [choice]
            mock_retry.return_value = resp

            # Finding WITHOUT 'rule_id' key
            finding = {
                'severity': 'WARNING',
                'message': 'test message',
                'snippet': 'x = input()',
                # 'rule_id' is intentionally missing
            }

            result = triage.triage_finding(finding)
            assert 'exploitability' in result
            assert result['finding_type'] == 'rule_confirmed'
            print("PASS: triage_finding handles missing 'rule_id' key")


def test_triage_finding_missing_severity():
    """triage_finding should not crash when finding is missing 'severity' key."""
    with mock.patch.object(triage, '_llm_client', _make_mock_client):
        with mock.patch.object(triage, '_call_with_retry') as mock_retry:
            resp = mock.MagicMock()
            choice = mock.MagicMock()
            choice.message.content = '{"explanation":"ok","exploitability":"low","suggested_fix":"none"}'
            resp.choices = [choice]
            mock_retry.return_value = resp

            # Finding WITHOUT 'severity' key
            finding = {
                'rule_id': 'test.rule',
                'message': 'test message',
                'snippet': 'x = input()',
                # 'severity' is intentionally missing
            }

            result = triage.triage_finding(finding)
            assert 'exploitability' in result
            assert result['finding_type'] == 'rule_confirmed'
            print("PASS: triage_finding handles missing 'severity' key")
