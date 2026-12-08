"""Streamlit front end for phishscan.  Run:  streamlit run app.py"""

import streamlit as st

from phishscan import analyze
from phishscan.report import to_html, to_markdown


def _cell(text) -> str:
    """Make untrusted text safe inside a Markdown table cell."""
    return str(text).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")


st.set_page_config(page_title="Link Analyzer")
st.title("Link Analyzer")
st.write("Paste a URL to see which parts of the address raise flags. The score comes from a set of rules.")

url = st.text_input("URL", placeholder="https://example.com/login", max_chars=2048)
online = st.checkbox("Run online checks", help="Checks DNS, domain age, and the HTTPS certificate where available. "
                     "If Google Safe Browsing is configured, it receives the URL.")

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
