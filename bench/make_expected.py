import json, os
HERE = "bench"
data = json.load(open(os.path.join(HERE, "results-final.json"), encoding="utf-8"))
expected = {
    "source": "results-final.json",
    "counts": {"tp": data["tp"], "fp": data["fp"], "fn": data["fn"], "tn": data["tn"]},
    "params": [
        {"path": row["path"], "kind": row["kind"], "param": row["param"],
         "vulnerable": row["vulnerable"], "techniques": row["techniques"]}
        for row in data["rows"]
    ],
}
json.dump(expected, open(os.path.join(HERE, "expected.json"), "w", encoding="utf-8"), indent=2)
print(len(expected["params"]), expected["counts"])
