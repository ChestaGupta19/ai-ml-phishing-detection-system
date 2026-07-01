from __future__ import annotations

import csv
import json
import math
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from .features import tokenize


@dataclass
class Prediction:
    label: str
    confidence: float
    phishing_probability: float


class PhishingModel:
    def __init__(self) -> None:
        self.class_doc_counts: Counter[str] = Counter()
        self.token_counts: dict[str, Counter[str]] = defaultdict(Counter)
        self.total_tokens: Counter[str] = Counter()
        self.vocabulary: set[str] = set()

    def train(self, rows: list[tuple[str, str]]) -> None:
        for label, text in rows:
            label = label.strip().lower()
            if label not in {"phishing", "legitimate"}:
                raise ValueError(f"Unsupported label: {label}")

            self.class_doc_counts[label] += 1
            tokens = tokenize(text)
            self.vocabulary.update(tokens)
            self.token_counts[label].update(tokens)
            self.total_tokens[label] += len(tokens)

        if set(self.class_doc_counts) != {"phishing", "legitimate"}:
            raise ValueError("Training data must include phishing and legitimate rows")

    def predict(self, text: str) -> Prediction:
        scores = {
            "phishing": self._log_probability("phishing", text),
            "legitimate": self._log_probability("legitimate", text),
        }
        phishing_prob = self._softmax_probability(scores, "phishing")
        label = "phishing" if phishing_prob >= 0.5 else "legitimate"
        confidence = phishing_prob if label == "phishing" else 1 - phishing_prob
        return Prediction(label=label, confidence=confidence, phishing_probability=phishing_prob)

    def _log_probability(self, label: str, text: str) -> float:
        total_docs = sum(self.class_doc_counts.values())
        class_prior = math.log(self.class_doc_counts[label] / total_docs)
        vocab_size = max(1, len(self.vocabulary))
        denominator = self.total_tokens[label] + vocab_size

        score = class_prior
        for token in tokenize(text):
            token_count = self.token_counts[label][token]
            score += math.log((token_count + 1) / denominator)
        return score

    @staticmethod
    def _softmax_probability(scores: dict[str, float], label: str) -> float:
        max_score = max(scores.values())
        exp_scores = {
            key: math.exp(value - max_score)
            for key, value in scores.items()
        }
        total = sum(exp_scores.values())
        return exp_scores[label] / total

    def save(self, path: Path) -> None:
        payload = {
            "class_doc_counts": dict(self.class_doc_counts),
            "token_counts": {
                label: dict(counts)
                for label, counts in self.token_counts.items()
            },
            "total_tokens": dict(self.total_tokens),
            "vocabulary": sorted(self.vocabulary),
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "PhishingModel":
        payload = json.loads(path.read_text(encoding="utf-8"))
        model = cls()
        model.class_doc_counts = Counter(payload["class_doc_counts"])
        model.token_counts = defaultdict(
            Counter,
            {
                label: Counter(counts)
                for label, counts in payload["token_counts"].items()
            },
        )
        model.total_tokens = Counter(payload["total_tokens"])
        model.vocabulary = set(payload["vocabulary"])
        return model


def load_training_csv(path: Path) -> list[tuple[str, str]]:
    with path.open(newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        return [(row["label"], row["text"]) for row in reader]
