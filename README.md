# AI/ML-Based Phishing Detection and Prevention System:

A cybersecurity web application that detects phishing URLs and suspicious messages using a hybrid approach of machine learning and rule-based risk analysis.

## Live Demo:

[View Live Project](https://ai-ml-phishing-detection-system.onrender.com)

## Repository:

[View Source Code](https://github.com/ChestaGupta19/ai-ml-phishing-detection-system)

## Overview:

This project is designed to identify phishing attempts by analyzing URLs and message text. It combines a machine learning classifier with explainable rule-based security checks to generate a phishing risk score and a prevention decision.

The system helps users understand whether a URL or message is safe, suspicious, or dangerous. It also explains why the input was flagged, making the result easier to interpret.

## Key Features:

- Hybrid AI/ML phishing detection using Naive Bayes and rule-based analysis
- Explainable risk scoring from `0` to `100`
- Prevention-focused decision engine with `allow`, `review`, `warn`, and `block` outcomes
- Detection of suspicious signals such as brand impersonation, shortened URLs, HTTP links, IP-based URLs, and credential-lure keywords
- Simple web interface for analyzing URLs and messages
- Lightweight Python backend with no heavy external dependencies

## Tech Stack:

| Category | Technologies |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python |
| Machine Learning | Multinomial Naive Bayes |
| Data Storage | CSV, JSON |
| Deployment | Render |
| Version Control | Git, GitHub |

## How It Works:

1. The user enters a URL or suspicious message.
2. The system extracts security-related features from the input.
3. The machine learning model predicts whether the input is phishing or legitimate.
4. Rule-based checks identify additional phishing indicators.
5. The system calculates a risk score.
6. A prevention decision is generated: `allow`, `review`, `warn`, or `block`.

## Project Structure:

```text
ai-ml-phishing-detection-system/
|-- app.py
|-- train.py
|-- requirements.txt
|-- README.md
|-- data/
|   `-- training_urls.csv
|-- models/
|   `-- phishing_model.json
`-- phishing_detector/
    |-- __init__.py
    |-- features.py
    |-- model.py
    `-- prevention.py
```

## Installation and Local Setup:

### 1. Clone the Repository

```bash
git clone https://github.com/ChestaGupta19/ai-ml-phishing-detection-system
```

### 2. Open the Project Folder

```bash
cd ai-ml-phishing-detection-system
```

### 3. Train the Model

```bash
python train.py
```

### 4. Run the Application

```bash
python app.py
```

### 5. Open in Browser

```text
http://127.0.0.1:8080
```

## Example Inputs:

### Phishing Example

```text
https://secure-login-paypal.verify-account.example/reset
```

### Legitimate Example

```text
https://www.microsoft.com/en-us/security
```

## Prevention Decisions:

| Decision | Meaning |
|---|---|
| `allow` | The input appears low risk |
| `review` | The input needs manual verification |
| `warn` | The input is suspicious and should be treated carefully |
| `block` | Strong phishing indicators were detected |

## Model and Detection Approach:

The project uses a hybrid detection approach:

- **Machine Learning Layer:** A Multinomial Naive Bayes classifier predicts whether input text is phishing or legitimate.
- **Rule-Based Layer:** Security rules detect suspicious URL and message patterns.
- **Prevention Layer:** The final risk score is converted into a practical decision such as `allow`, `review`, `warn`, or `block`.

## Suspicious Signals Detected:

The system can identify signals such as:

- Credential or payment-related keywords
- Urgent or threatening language
- Shortened URLs
- Plain HTTP links
- IP-address based URLs
- Excessive subdomains
- Brand impersonation patterns
- Long or suspicious URLs

## Deployment:

The project is deployed using Render.

```text
Live URL: https://ai-ml-phishing-detection-system.onrender.com
```

Render deployment settings:

```text
Build Command: python train.py
Start Command: python app.py
Environment Variable:
HOST = 0.0.0.0
```

## Future Enhancements:

- Add a larger real-world phishing dataset
- Improve model accuracy using advanced ML libraries such as scikit-learn
- Add email header analysis
- Add browser extension support
- Store scan history and analytics
- Add user authentication
- Add an admin dashboard for threat monitoring

## Author:

**Chesta Gupta**

## License:

This project is for educational and portfolio purposes.

