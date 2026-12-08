"""Run the Streamlit UI headlessly with streamlit.testing (skipped if streamlit isn't installed)."""

from pathlib import Path

import pytest

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest


def run(url):
    at = AppTest.from_file(str(Path(__file__).resolve().parent.parent / "app.py"), default_timeout=30).run()
    at.text_input[0].input(url)
    at.button[0].click().run()
    return at


def test_high_risk_url_shows_error_and_reasons():
    at = run("http://paypal-login-verify.com/account")
    assert not at.exception
    assert "HIGH" in at.error[0].value
    assert any("`brand_impersonation`" in m.value for m in at.markdown)


def test_clean_url_shows_success():
    at = run("https://www.wikipedia.org/")
    assert not at.exception and "LOW" in at.success[0].value


def test_empty_input_message():
    at = run("")
    assert "Please enter a URL" in at.error[0].value
