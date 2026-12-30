# URL Alert - Phishing URL and Email Indicator Scanner

## Features
- URL scanning combines URL-text checks with the trained Gradient Boosting model.
- Email scanning uses rule-based sender, Reply-To, subject and message indicators. It is **not** an ML email classifier.
- URL and email reports are separate. Each report includes an explicit MARK/status and score.
- Copy or download each report as a separate `.txt` file.

## Setup (Windows)
1. Install Python 3.10 or later.
2. Open a terminal in this folder.
3. Run `python -m venv .venv`
4. Activate it: `.venv\\Scripts\\activate`
5. Install packages: `pip install -r requirements.txt`
6. Start the app: `python app.py`
7. Open `http://127.0.0.1:5000`.

Keep `phishing.csv`, `feature.py`, `app.py`, and `static/` in this same project folder. The CSV must contain a `class` column and use `-1` to represent phishing, with feature columns matching `FeatureExtraction` exactly.

## Important limitations
- Results are advisory and can contain false positives or false negatives.
- A low-risk result is not a guarantee that a site or email is safe.
- Email analysis is rule-based, not a trained machine-learning email model.
- The backend blocks private/local IP destinations and does not follow redirects. This is a local student-project baseline, not a production-grade internet security gateway.
- Never enter real passwords, OTPs, PINs, CVVs, or other secrets into test emails.
