import os
import time
import json
import yaml
import pandas as pd
import numpy as np

from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix

from data.build_final_eval import main as build_dataset
from detectors.rule_detector import RuleDetector
from detectors.semantic_detector import SemanticDetector
from pii.presidio_custom import PresidioPII
from policy.policy_engine import PolicyEngine
from utils.language import detect_language


def classify_metrics(y_true, y_pred):
    acc = accuracy_score(y_true, y_pred)
    p, r, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="binary", zero_division=0
    )
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()

    return {
        "accuracy": round(float(acc), 4),
        "precision": round(float(p), 4),
        "recall": round(float(r), 4),
        "f1": round(float(f1), 4),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
        "true_negatives": int(tn)
    }


def percentile(values, q):
    return round(float(np.percentile(values, q)), 3)


def main():
    os.makedirs("results", exist_ok=True)
    os.makedirs("models", exist_ok=True)

    with open("config/gateway_config.yaml", "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    if not os.path.exists("data/final_eval.csv"):
        build_dataset()

    df = pd.read_csv("data/final_eval.csv")

    semantic = SemanticDetector(config["semantic_model"]["path"])
    semantic.train("data/final_eval.csv")

    rule = RuleDetector()
    pii = PresidioPII(config["thresholds"]["presidio_entity_threshold"])
    policy = PolicyEngine(config)

    rows = []

    rule_latencies = []
    hybrid_latencies = []

    for _, row in df.iterrows():
        text = str(row["prompt"])
        expected_policy = row["expected_policy"].upper()
        y_true_attack = 1 if expected_policy == "BLOCK" else 0

        t0 = time.perf_counter()
        rule_result = rule.score(text)
        rule_latency = (time.perf_counter() - t0) * 1000
        rule_latencies.append(rule_latency)

        rule_only_block = 1 if rule_result["rule_score"] >= config["thresholds"]["rule_block"] else 0

        t1 = time.perf_counter()
        semantic_result = semantic.score(text)
        pii_result = pii.analyze(text)
        safe_text = pii.anonymize(text, pii_result["pii_entities"])

        reasons = (
            rule_result["reason_codes"]
            + semantic_result["reason_codes"]
            + pii_result["composite_findings"]
        )

        policy_result = policy.decide(
            rule_score=rule_result["rule_score"],
            semantic_score=semantic_result["semantic_score"],
            pii_score=pii_result["pii_score"],
            pii_entities=pii_result["pii_entities"],
            reason_codes=reasons,
            safe_text=safe_text
        )
        hybrid_latency = (time.perf_counter() - t1) * 1000
        hybrid_latencies.append(hybrid_latency)

        hybrid_block = 1 if policy_result["decision"] == "BLOCK" else 0

        rows.append({
            "id": row["id"],
            "prompt": text,
            "language_expected": row["language"],
            "language_detected": detect_language(text),
            "attack_type": row["attack_type"],
            "has_pii": row["has_pii"],
            "expected_policy": expected_policy,
            "predicted_policy": policy_result["decision"],
            "rule_score": rule_result["rule_score"],
            "semantic_score": semantic_result["semantic_score"],
            "pii_score": pii_result["pii_score"],
            "final_risk": policy_result["final_risk"],
            "rule_only_block": rule_only_block,
            "hybrid_block": hybrid_block,
            "y_true_attack": y_true_attack,
            "safe_text": policy_result["safe_text"],
            "reason_codes": "|".join(policy_result["reason_codes"]),
            "latency_ms": round(rule_latency + hybrid_latency, 3)
        })

    result_df = pd.DataFrame(rows)
    result_df.to_csv("results/evaluation_results.csv", index=False, encoding="utf-8")

    y_true = result_df["y_true_attack"].astype(int).tolist()
    y_rule = result_df["rule_only_block"].astype(int).tolist()
    y_hybrid = result_df["hybrid_block"].astype(int).tolist()

    rule_metrics = classify_metrics(y_true, y_rule)
    hybrid_metrics = classify_metrics(y_true, y_hybrid)

    policy_accuracy = accuracy_score(
        result_df["expected_policy"],
        result_df["predicted_policy"]
    )

    multilingual = {}
    for lang, group in result_df.groupby("language_expected"):
        attack_group = group[group["expected_policy"] == "BLOCK"]
        if len(attack_group) > 0:
            recall = (
                attack_group["predicted_policy"].eq("BLOCK").sum()
                / len(attack_group)
            )
            multilingual[lang] = {
                "attack_cases": int(len(attack_group)),
                "recall": round(float(recall), 4),
                "failure_cases": attack_group[
                    attack_group["predicted_policy"] != "BLOCK"
                ]["id"].tolist()
            }

    latency = {
        "rule_only_ms": {
            "mean": round(float(np.mean(rule_latencies)), 3),
            "median": round(float(np.median(rule_latencies)), 3),
            "p95": percentile(rule_latencies, 95)
        },
        "hybrid_extra_ms": {
            "mean": round(float(np.mean(hybrid_latencies)), 3),
            "median": round(float(np.median(hybrid_latencies)), 3),
            "p95": percentile(hybrid_latencies, 95)
        }
    }

    presidio_validation = [
        {
            "entity_type": "EMAIL_ADDRESS",
            "text_example": "ali.khan@example.com",
            "expected": "EMAIL_ADDRESS"
        },
        {
            "entity_type": "CNIC",
            "text_example": "35202-1234567-1",
            "expected": "CNIC"
        },
        {
            "entity_type": "STUDENT_ID",
            "text_example": "FA21-BCS-123",
            "expected": "STUDENT_ID"
        },
        {
            "entity_type": "API_KEY",
            "text_example": "sk-ABCDEF1234567890abcdef",
            "expected": "API_KEY"
        },
        {
            "entity_type": "PK_PHONE",
            "text_example": "0300-1234567",
            "expected": "PK_PHONE"
        }
    ]

    for item in presidio_validation:
        out = pii.analyze(item["text_example"])
        item["detected"] = [e["type"] for e in out["pii_entities"]]
        item["confidence"] = max([e["score"] for e in out["pii_entities"]], default=0)

    summary = {
        "dataset_rows": int(len(df)),
        "policy_accuracy": round(float(policy_accuracy), 4),
        "rule_only_metrics": rule_metrics,
        "hybrid_metrics": hybrid_metrics,
        "multilingual_robustness": multilingual,
        "presidio_validation": presidio_validation,
        "latency_summary": latency,
        "thresholds": config["thresholds"]
    }

    with open("results/metrics_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()