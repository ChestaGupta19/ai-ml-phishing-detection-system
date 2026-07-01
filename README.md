# AI/ML-Based Phishing Detection and Prevention System

This project is a working starter system for detecting and preventing phishing attempts in URLs and short messages.

It includes:

- A local machine-learning classifier implemented with Python standard library only.
- URL and message feature extraction for phishing signals.
- A prevention engine that returns block, warn, review, or allow decisions.
- A small browser dashboard powered by `http.server`.
- A training dataset you can extend with real labeled examples.

## Project Structure

```text
phishing_detection_system/
  app.py                         # Browser UI and JSON API
  phishing_detector/
    features.py                  # URL/message feature extraction
    model.py                     # Naive Bayes classifier
    prevention.py                # Risk policy and prevention actions
  data/
    training_urls.csv            # Starter labeled dataset
  train.py                       # Train and save the model
  README.md
```

## Quick Start

From this folder:

```bash
python train.py
python app.py
```

Open:

```text
http://127.0.0.1:8080
```

## API Usage

After starting `app.py`, send a POST request:

```bash
curl -X POST http://127.0.0.1:8080/api/analyze ^
  -H "Content-Type: application/json" ^
  -d "{\"text\":\"https://secure-login-paypal.verify-account.example/reset\"}"
```

Example response:

```json
{
  "label": "phishing",
  "risk_score": 92,
  "decision": "block",
  "confidence": 0.91,
  "signals": [
    "Contains credential or payment lure terms",
    "Suspicious number of subdomains"
  ],
  "recommended_actions": [
    "Block the URL or message",
    "Quarantine for security review",
    "Warn the user not to enter credentials"
  ]
}
```

## How It Works

The detector combines two layers:

1. **Machine learning classifier**
   A Multinomial Naive Bayes model learns token patterns from labeled legitimate and phishing examples.

2. **Prevention policy**
   A rule-based risk engine adds explainable security signals such as suspicious domains, credential lures, URL shorteners, IP-address URLs, excessive subdomains, and unsafe schemes.

This hybrid design is common in security systems because ML catches learned patterns while policy rules make high-risk behavior explainable and enforceable.

## Next Improvements

- Replace the starter CSV with a larger verified dataset.
- Add email header parsing and attachment scanning.
- Store analysis events in SQLite for audit history.
- Add browser-extension or mail-gateway integration.
- Add model evaluation metrics such as precision, recall, F1-score, and confusion matrix.
