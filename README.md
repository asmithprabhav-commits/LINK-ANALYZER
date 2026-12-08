# Link Analyzer

This started as a Streamlit page with five URL checks. The same checker now runs from the terminal, the Streamlit page, and a small FastAPI app.

One thing the first version got wrong was treating a version number in a path as an IP address. Now the checker splits the URL into its parts first and checks for an IP only in the hostname. Each finding says what matched and how many points it added.

## Run it

Use Python 3.11 or newer and run these commands from the repo folder.

```sh
python -m pip install -r requirements.txt
python -m phishscan "http://example.com/account/verify/password"
```

This gives 25/100 (medium). The plain HTTP address adds 10 points, and the three account-related words add 15. The command reads the URL as text and doesn't visit the page.

The Streamlit page uses a separate requirements file.

```sh
python -m pip install -r requirements-ui.txt
python -m streamlit run app.py
```

For the API, run `python -m uvicorn phishscan.api:app` and open the [local API docs](http://127.0.0.1:8000/docs). The CLI also supports `--format json`, `markdown`, and `html`. It exits with 1 for a high score and 2 for invalid input.

## What the score tells you

The score adds up rule points and stops at 100. Medium starts at 25 and high at 50. A legitimate site can trigger the rules, and a low score can miss a phishing link. The offline checker only sees the address, so it can't tell what a page displays.

Online checks are off by default. Use `--online` or the Streamlit checkbox to check DNS, domain registration, and the HTTPS certificate where applicable. Set `GOOGLE_SAFE_BROWSING_KEY` in the environment to enable reputation lookups, which send the URL to Google. See the [security notes](SECURITY.md) before exposing the API publicly.

## What showed up in testing

The saved [offline evaluation](results/evaluation.md) used a separate set of 790 phishing links and 1,000 popular homepages as a benign comparison. At 25 points the checker caught about 62% of the phishing links and flagged 8 of the 1,000 homepages. The homepage sample is easier than everyday traffic, so that false-positive rate is specific to this sample.

The [changelog](CHANGELOG.md) records what changed from the first version. Run the tests locally with these commands.

```sh
python -m pip install -r requirements-dev.txt -r requirements-ui.txt
python -m pytest -q
```
