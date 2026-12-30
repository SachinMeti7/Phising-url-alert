
import ipaddress
import socket
from pathlib import Path
from functools import lru_cache
from urllib.parse import urlparse

import pandas as pd
import requests
from flask import Flask, jsonify, request
from sklearn.ensemble import GradientBoostingClassifier

from feature import FeatureExtraction


# -----------------------------
# Load and train the ML model
# -----------------------------

data = pd.read_csv(Path(__file__).resolve().with_name("phishing.csv"))

if "Index" in data.columns:
    data = data.drop(columns=["Index"])

if "class" not in data.columns:
    raise ValueError("Dataset must contain a 'class' column.")

X = data.drop(columns=["class"])
y = data["class"]

model = GradientBoostingClassifier(
    max_depth=4,
    learning_rate=0.7,
    random_state=42
)

model.fit(X, y)

# Confirm that the dataset uses -1 for phishing.
if -1 not in model.classes_:
    raise ValueError(
        "The model dataset must use -1 as the phishing class."
    )

PHISHING_CLASS_INDEX = list(model.classes_).index(-1)

app = Flask(__name__)


# -----------------------------
# URL validation
# -----------------------------

def is_public_url(url):
    try:
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            return False

        if not parsed.hostname:
            return False

        if parsed.username or parsed.password:
            return False

        hostname = parsed.hostname

        # Reject localhost and local machine names.
        if hostname.lower() in ("localhost", "localhost.localdomain"):
            return False

        # Resolve the hostname and reject private or unsafe IPs.
        addresses = socket.getaddrinfo(
            hostname,
            None,
            type=socket.SOCK_STREAM
        )

        if not addresses:
            return False

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False

        return True

    except (ValueError, socket.gaierror, OSError):
        return False


# -----------------------------
# Prediction
# -----------------------------

@lru_cache(maxsize=128)
def predict_url(url):
    response = requests.get(
        url,
        timeout=5,
        allow_redirects=False,
        headers={"User-Agent": "URLAlertSecurityScanner/1.0"}
    )

    # Do not follow redirects without validating the destination.
    if response.is_redirect or response.is_permanent_redirect:
        raise ValueError(
            "Redirect detected. Submit the destination URL separately."
        )

    response.raise_for_status()

    extractor = FeatureExtraction(
        url,
        response=response,
        external_checks=True
    )

    features = extractor.getFeaturesList()

    if len(features) != X.shape[1]:
        raise ValueError(
            "Feature count does not match the trained model."
        )

    probabilities = model.predict_proba([features])[0]

    phishing_probability = float(
        probabilities[PHISHING_CLASS_INDEX]
    )

    return round(phishing_probability * 100, 2)


# -----------------------------
# Flask routes
# -----------------------------

@app.get("/")
def home():
    return app.send_static_file("index.html")


@app.post("/predict")
def predict():
    body = request.get_json(silent=True) or {}
    url = body.get("url", "")

    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "Enter a valid URL."}), 400

    url = url.strip()

    if len(url) > 2048:
        return jsonify({"error": "URL is too long."}), 400

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return jsonify({
            "error": "Enter a complete HTTP or HTTPS URL."
        }), 400

    if not is_public_url(url):
        return jsonify({
            "error": (
                "Network scanning is blocked for restricted or unresolvable "
                "addresses. A local-only URL assessment is available."
            ),
            "code": "network_scan_blocked"
        }), 400

    try:
        score = predict_url(url)

        return jsonify({
            "phishing": score,
            "status": (
                "High risk" if score >= 55
                else "Suspicious" if score >= 25
                else "Low risk"
            )
        })

    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    except requests.RequestException:
        return jsonify({
            "error": "The website could not be reached."
        }), 503

    except Exception:
        app.logger.exception("Prediction failed")
        return jsonify({
            "error": "Prediction failed. Check the server configuration."
        }), 500


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
