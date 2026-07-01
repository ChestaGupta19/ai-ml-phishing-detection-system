from pathlib import Path

from phishing_detector.model import PhishingModel, load_training_csv


ROOT = Path(__file__).resolve().parent
DATA_PATH = ROOT / "data" / "training_urls.csv"
MODEL_PATH = ROOT / "models" / "phishing_model.json"


def main() -> None:
    rows = load_training_csv(DATA_PATH)
    model = PhishingModel()
    model.train(rows)
    model.save(MODEL_PATH)
    print(f"Trained on {len(rows)} examples")
    print(f"Saved model to {MODEL_PATH}")


if __name__ == "__main__":
    main()
