from __future__ import annotations

from .features import Signal
from .model import Prediction


def assess_prevention(prediction: Prediction, signals: list[Signal]) -> dict:
    signal_score = sum(signal.weight for signal in signals)
    ml_score = round(prediction.phishing_probability * 70)
    risk_score = min(100, ml_score + signal_score)

    if risk_score >= 80:
        decision = "block"
        actions = [
            "Block the URL or message",
            "Quarantine for security review",
            "Warn the user not to enter credentials",
            "Log the event for incident response",
        ]
    elif risk_score >= 55:
        decision = "warn"
        actions = [
            "Show a high-risk warning",
            "Disable clickable links until reviewed",
            "Ask the user to verify the sender through another channel",
        ]
    elif risk_score >= 35:
        decision = "review"
        actions = [
            "Send to manual review or sandbox analysis",
            "Allow only after additional verification",
        ]
    else:
        decision = "allow"
        actions = [
            "Allow the content",
            "Keep passive logging for audit and model improvement",
        ]

    return {
        "label": prediction.label,
        "risk_score": risk_score,
        "decision": decision,
        "confidence": round(prediction.confidence, 3),
        "phishing_probability": round(prediction.phishing_probability, 3),
        "signals": [signal.description for signal in signals],
        "recommended_actions": actions,
    }
