def calculate(tp: int, fp: int, fn: int) -> dict:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision * 100, 1),
        "recall": round(recall * 100, 1),
        "f1": round(f1 * 100, 1),
    }


def aggregate(language_metrics: list[dict]) -> dict:
    """Aggregate a list of per-file metrics into overall metrics."""
    tp = sum(m["tp"] for m in language_metrics)
    fp = sum(m["fp"] for m in language_metrics)
    fn = sum(m["fn"] for m in language_metrics)
    return calculate(tp, fp, fn)
