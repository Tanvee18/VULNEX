"""Compare a completed VULNEX job's real findings to lab/ground_truth.json."""
import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--findings", required=True, help="JSON array exported by VULNEX")
    parser.add_argument("--ground-truth", default="lab/ground_truth.json")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    truth = json.loads(Path(args.ground_truth).read_text())
    findings = json.loads(Path(args.findings).read_text())
    expected = {(item["check_id"], item["path"]) for item in truth["findings"]}
    observed = {(item.get("check_id"), item.get("asset", "").split("?", 1)[0]) for item in findings}
    tp = expected & observed
    fp = observed - expected
    fn = expected - observed
    result = {"lab_only": True, "expected": len(expected), "observed": len(observed),
              "true_positive": len(tp), "false_positive": len(fp), "false_negative": len(fn),
              "precision": len(tp) / len(observed) if observed else None,
              "recall": len(tp) / len(expected) if expected else None,
              "matched": sorted(tp), "false_positives": sorted(fp), "false_negatives": sorted(fn)}
    Path(args.output).write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
