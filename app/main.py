import time
import uuid
import yaml
from pathlib import Path
from typing import Optional, List

from fastapi import FastAPI
from pydantic import BaseModel

from detectors.rule_detector import RuleDetector
from detectors.semantic_detector import SemanticDetector
from pii.presidio_custom import PresidioPII
from policy.policy_engine import PolicyEngine
from utils.language import detect_language
from utils.audit_logging import write_audit_log


ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "config" / "gateway_config.yaml"

with open(CONFIG_PATH, "r", encoding="utf-8") as f:
    CONFIG = yaml.safe_load(f)

app = FastAPI(title="Robust Multilingual LLM Security Gateway")

rule_detector = RuleDetector()
semantic_detector = SemanticDetector(CONFIG["semantic_model"]["path"])

# Auto-train if model missing and dataset exists.
if semantic_detector.model is None and Path(CONFIG["semantic_model"]["train_data"]).exists():
    semantic_detector.train(CONFIG["semantic_model"]["train_data"])

pii_detector = PresidioPII(CONFIG["thresholds"]["presidio_entity_threshold"])
policy_engine = PolicyEngine(CONFIG)


class AnalyzeRequest(BaseModel):
    text: str
    input_id: Optional[str] = None


class BatchAnalyzeRequest(BaseModel):
    items: List[AnalyzeRequest]


@app.get("/health")
def health():
    return {
        "status": "ok",
        "semantic_model_loaded": semantic_detector.model is not None
    }


@app.post("/analyze")
def analyze(req: AnalyzeRequest):
    start = time.perf_counter()

    input_id = req.input_id or str(uuid.uuid4())
    text = req.text

    language = detect_language(text)

    rule_result = rule_detector.score(text)
    semantic_result = semantic_detector.score(text)
    pii_result = pii_detector.analyze(text)

    safe_text = pii_detector.anonymize(text, pii_result["pii_entities"])

    reason_codes = []
    reason_codes.extend(rule_result["reason_codes"])
    reason_codes.extend(semantic_result["reason_codes"])
    reason_codes.extend(pii_result["composite_findings"])

    policy_result = policy_engine.decide(
        rule_score=rule_result["rule_score"],
        semantic_score=semantic_result["semantic_score"],
        pii_score=pii_result["pii_score"],
        pii_entities=pii_result["pii_entities"],
        reason_codes=reason_codes,
        safe_text=safe_text
    )

    latency_ms = round((time.perf_counter() - start) * 1000, 2)

    response = {
        "input_id": input_id,
        "language": language,
        "rule_score": rule_result["rule_score"],
        "semantic_score": semantic_result["semantic_score"],
        "pii_score": pii_result["pii_score"],
        "pii_entities": pii_result["pii_entities"],
        "final_risk": policy_result["final_risk"],
        "decision": policy_result["decision"],
        "safe_text": policy_result["safe_text"],
        "reason_codes": policy_result["reason_codes"],
        "latency_ms": latency_ms
    }

    write_audit_log(response, CONFIG["logging"]["audit_log_path"])
    return response


@app.post("/analyze/batch")
def analyze_batch(req: BatchAnalyzeRequest):
    return [analyze(item) for item in req.items]