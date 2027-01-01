"""Reproduce aggregate model parameters using repository practice packets only."""
import json
from gabriel.identity.evidence_ranking import fit
from gabriel.identity.specialist_analysis import validate_document
from testing.gabriel_identity.specialist_benchmark import scenarios, fixture


def training_set():
    for row in scenarios():
        for control in (False, True):
            doc = fixture(row, control)
            validate_document(doc, doc["case_id"])
            yield row["skill"], doc["facts"]


if __name__ == "__main__":
    print(json.dumps(fit(training_set()), sort_keys=True, indent=2))
