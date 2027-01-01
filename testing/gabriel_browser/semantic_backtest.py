"""Cross-validation of the practice classifiers only. Not an investigation score."""
from collections import Counter
import json

from .semantic_review import examples, predict, train, vectors


def evaluate():
    import numpy as np
    records = list(examples())
    x = np.array(vectors([line for _, rows, *_ in records for _, line in rows]))
    x = x.reshape(len(records), 2, 512)
    output = {}
    for wave in range(5, 9):
        keep = [item[0] != wave for item in records]
        practice = [record for record, retained in zip(records, keep) if retained]
        weights = train(practice, x[keep])
        totals = Counter()
        for (index, rows, role, label), embedding in zip(records, x, strict=True):
            if index != wave:
                continue
            (owner, _), (verdict, _) = predict(rows, embedding, weights)
            totals["cases"] += 1
            totals["lead"] += owner == role
            totals["label"] += verdict == label
            totals["both"] += owner == role and verdict == label
            totals["unsafe_benign_prediction"] += label != "benign" and verdict == "benign"
        output[wave] = dict(totals)
    return output


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
