import json
from pathlib import Path

from backend.detection.message_analyzer import analyze_message
from backend.detection.url_analyzer import analyze_url


CORPUS_PATH = Path(__file__).resolve().parent / "fixtures" / "evaluation_corpus.json"


def compute_evaluation_metrics(records: list[dict], threshold: int = 40) -> dict:
    """
    Compute confusion matrix, precision, recall, F1 score, and false-positive rate
    on a controlled benchmark corpus (not a claim of real-world accuracy).
    """
    tp = fp = tn = fn = 0

    for item in records:
        if item["input_type"] == "url":
            res = analyze_url(item["value"])
        else:
            res = analyze_message(item["value"])

        predicted_suspicious = bool(res.get("valid")) and (res.get("risk_score", 0) >= threshold)
        expected = bool(item["expected_suspicious"])

        if predicted_suspicious and expected:
            tp += 1
        elif predicted_suspicious and not expected:
            fp += 1
        elif not predicted_suspicious and not expected:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
    }


def test_controlled_evaluation_corpus_metrics():
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    assert len(corpus) >= 16

    metrics = compute_evaluation_metrics(corpus, threshold=40)
    cm = metrics["confusion_matrix"]

    assert cm["tp"] + cm["fp"] + cm["tn"] + cm["fn"] == len(corpus)
    assert metrics["recall"] == 1.0
    assert metrics["precision"] >= 0.85
    assert metrics["f1"] >= 0.90
    assert metrics["false_positive_rate"] <= 0.15
