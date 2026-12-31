"""Tests for _plain_title function (card 5862)."""

import pytest
from report import _plain_title


def test_retrieval_size_and_tokenizer_speed_no_longer_match_inside_words():
    # "eval" in "retrieval" no longer matches; "token" in "tokenizer" no longer matches
    assert _plain_title("python.retrieval-size") == "Retrieval size"
    assert _plain_title("tokenizer-speed") == "Tokenizer speed"


def test_package_advisory_gets_known_hole_heading():
    # CVE
    assert _plain_title("pip-audit.cve-2021-108") == "An installed package has a known security hole (CVE-2021-108)"
    assert _plain_title("pip-audit.CVE-2021-108") == "An installed package has a known security hole (CVE-2021-108)"
    # GHSA - uppercase in heading
    assert _plain_title("pip-audit.ghsa-xxxx-xxxx-xxxx") == "An installed package has a known security hole (GHSA-XXXX-XXXX-XXXX)"
    assert _plain_title("pip-audit.GHSA-ABCD-EFGH-IJKL") == "An installed package has a known security hole (GHSA-ABCD-EFGH-IJKL)"
    # PYSEC - uppercase in heading
    assert _plain_title("pip-audit.pysec-2021-108") == "An installed package has a known security hole (PYSEC-2021-108)"
    assert _plain_title("pip-audit.PYSEC-2021-108") == "An installed package has a known security hole (PYSEC-2021-108)"


def test_word_list_entries_still_find_their_heading():
    # sqli, sqlalchemy -> sql heading
    assert _plain_title("python.sqli") == "A visitor can change the database question"
    assert _plain_title("python.sqlalchemy") == "A visitor can change the database question"
    # secrets, passwords, tokens, credentials -> secret heading
    assert _plain_title("python.secrets") == "A password or key is written in the code"
    assert _plain_title("python.passwords") == "A password or key is written in the code"
    assert _plain_title("python.tokens") == "A password or key is written in the code"
    assert _plain_title("python.credentials") == "A password or key is written in the code"
    # deserialization -> deserialization heading
    assert _plain_title("python.deserialization") == "Data from outside is loaded in an unsafe way"
    # innerhtml -> xss heading (already in list)
    assert _plain_title("python.innerhtml") == "A visitor can put their own script on the page"


def test_old_test_report_passes_unchanged():
    # These are the exact assertions from test_report.py::test_headings_are_plain_words_and_the_rule_name_stays_for_the_developer
    assert _plain_title("backend.rules.sql-injection-string-concat") == "A visitor can change the database question"
    assert _plain_title("python.flask.security.injection.user-eval.eval-injection") == "A visitor\u0027s text is run as program code"
    assert _plain_title("javascript.lang.security.detect-child-process.detect-child-process") == "A visitor can run commands on the server"
    assert _plain_title("some.pack.odd-new_thing") == "Odd new thing"
    assert _plain_title(None) == "Something to look at"


def test_existing_words_still_work():
    # Ensure original word list entries still match
    assert _plain_title("python.sql-injection") == "A visitor can change the database question"
    assert _plain_title("python.eval-detected") == "A visitor\u0027s text is run as program code"
    assert _plain_title("python.code-injection") == "A visitor\u0027s text is run as program code"
    assert _plain_title("python.child-process") == "A visitor can run commands on the server"
    assert _plain_title("python.password") == "A password or key is written in the code"
    assert _plain_title("python.api-key") == "A password or key is written in the code"
    assert _plain_title("python.token") == "A password or key is written in the code"
    assert _plain_title("python.credential") == "A password or key is written in the code"
    assert _plain_title("python.innerhtml") == "A visitor can put their own script on the page"
    assert _plain_title("python.debug") == "Debug mode is left on"
    assert _plain_title("python.bind") == "The program answers to the whole internet"
    assert _plain_title("python.path-traversal") == "A visitor can reach files they should not"
    assert _plain_title("python.ssrf") == "A visitor can make the server open any address"
    assert _plain_title("python.pickle") == "Data from outside is loaded in an unsafe way"
    assert _plain_title("python.yaml-load") == "Data from outside is loaded in an unsafe way"
    assert _plain_title("python.csrf") == "Forms can be sent from another site in a user\u0027s name"
    assert _plain_title("python.md5") == "Old, weak encryption is used"
    assert _plain_title("python.sha1") == "Old, weak encryption is used"
    assert _plain_title("python.weak-hash") == "Old, weak encryption is used"
