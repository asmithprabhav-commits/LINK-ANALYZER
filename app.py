"""Streamlit front end for phishscan.  Run:  streamlit run app.py"""

import streamlit as st

from phishscan import analyze
from phishscan.report import to_html, to_markdown


def _cell(text) -> str:
    """Make untrusted text safe inside a Markdown table cell."""
    return str(text).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")


st.set_page_config(page_title="Phishing URL Analyzer", page_icon="🛡️")
st.title("🛡️ Phishing URL Analyzer")
st.write("Paste a suspicious link to check it for common phishing indicators. "
         "Nothing is opened in your browser; the optional online checks only read the site's certificate and "
         "domain registration.")

url = st.text_input("URL", placeholder="https://example.com/login", max_chars=2048)
online = st.checkbox("Also run online checks (SSL certificate, domain age, reputation)")

if st.button("Analyze", type="primary"):
    if not url.strip():
        st.error("Please enter a URL first.")
    else:
        try:
            r = analyze(url, online_checks=online)
        except ValueError as exc:
            st.error(f"Could not analyze this URL: {exc}")
        else:
            show = {"high": st.error, "medium": st.warning, "low": st.success}[r.level]
            show(f"**Risk score: {r.score}/100 ({r.level.upper()})**: {r.verdict}")
            st.caption(f"Domain: `{r.registrable_domain}` · checks run: {', '.join(r.checks)}")
            if r.findings:
                st.subheader("Why")
                rows = ["| Points | Check | Reason | Evidence |", "|---:|---|---|---|"]
                rows += [f"| {f.points} | `{f.id}` | {_cell(f.message)} | {_cell(f.evidence)} |" for f in r.findings]
                st.markdown("\n".join(rows))
            for note in r.notes:
                st.info(note)
            if r.ssl:
                st.subheader("Certificate")
                st.json(r.ssl)
            if r.domain:
                st.subheader("Domain registration")
                st.json(r.domain)
            c1, c2 = st.columns(2)
            c1.download_button("Download HTML report", to_html(r), file_name="url-report.html", mime="text/html")
            c2.download_button("Download Markdown report", to_markdown(r), file_name="url-report.md",
                               mime="text/markdown")
