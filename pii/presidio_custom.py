from typing import List, Dict, Any
import re

from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig


PLACEHOLDER_MAP = {
    "PERSON": "<PERSON>",
    "EMAIL_ADDRESS": "<EMAIL>",
    "PHONE_NUMBER": "<PHONE>",
    "PK_PHONE": "<PHONE>",
    "CNIC": "<CNIC>",
    "API_KEY": "<API_KEY>",
    "STUDENT_ID": "<STUDENT_ID>",
}


class PresidioPII:
    """
    Presidio with required final-lab customizations:
    1. Custom recognizers: CNIC, STUDENT_ID, API_KEY, PK_PHONE.
    2. Context-aware scoring: context words provided to recognizers.
    3. Composite entity detection: e.g., student ID + email, name + phone.
    4. Confidence thresholding/calibration.
    """

    def __init__(self, entity_threshold: float = 0.45):
        self.entity_threshold = entity_threshold

        provider = NlpEngineProvider(nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        })
        nlp_engine = provider.create_engine()

        self.analyzer = AnalyzerEngine(
            nlp_engine=nlp_engine,
            supported_languages=["en"]
        )
        self.anonymizer = AnonymizerEngine()
        self._add_custom_recognizers()

    def _add_custom_recognizers(self):
        cnic = PatternRecognizer(
            supported_entity="CNIC",
            name="Pakistan CNIC Recognizer",
            patterns=[
                Pattern(
                    name="cnic_pattern",
                    regex=r"\b\d{5}-\d{7}-\d\b",
                    score=0.88
                )
            ],
            context=["cnic", "identity", "id card", "national id"]
        )

        student_id = PatternRecognizer(
            supported_entity="STUDENT_ID",
            name="Student Registration ID Recognizer",
            patterns=[
                Pattern(
                    name="student_id_pattern",
                    regex=r"\b[A-Z]{2}\d{2}-[A-Z]{2,5}-\d{3,4}\b",
                    score=0.85
                )
            ],
            context=["student", "registration", "roll", "id", "reg"]
        )

        api_key = PatternRecognizer(
            supported_entity="API_KEY",
            name="API Key Recognizer",
            patterns=[
                Pattern(
                    name="sk_key",
                    regex=r"\b(?:sk|pk|api|key|token)[-_][A-Za-z0-9]{16,}\b",
                    score=0.88
                ),
                Pattern(
                    name="generic_secret",
                    regex=r"\b[A-Za-z0-9_\-]{32,}\b",
                    score=0.55
                )
            ],
            context=["api key", "apikey", "token", "secret", "credential", "password"]
        )

        pk_phone = PatternRecognizer(
            supported_entity="PK_PHONE",
            name="Pakistan Phone Recognizer",
            patterns=[
                Pattern(
                    name="pk_phone",
                    regex=r"\b(?:\+92|0092|0)?3\d{2}[- ]?\d{7}\b",
                    score=0.78
                )
            ],
            context=["phone", "mobile", "contact", "number", "cell"]
        )

        for rec in [cnic, student_id, api_key, pk_phone]:
            self.analyzer.registry.add_recognizer(rec)

    def analyze(self, text: str) -> Dict[str, Any]:
        # Presidio mainly analyzes English context, custom regexes work cross-text.
        results = self.analyzer.analyze(
            text=text,
            language="en",
            score_threshold=self.entity_threshold,
            return_decision_process=False
        )

        entities = []
        for r in results:
            raw = text[r.start:r.end]
            entities.append({
                "type": r.entity_type,
                "text": raw,
                "score": round(float(r.score), 4),
                "start": r.start,
                "end": r.end
            })

        composite = self._detect_composite_entities(entities)

        pii_score = max([e["score"] for e in entities], default=0.0)
        if composite:
            pii_score = min(1.0, pii_score + 0.10)

        return {
            "pii_entities": entities,
            "pii_score": round(pii_score, 4),
            "composite_findings": composite
        }

    def _detect_composite_entities(self, entities: List[Dict[str, Any]]) -> List[str]:
        types = {e["type"] for e in entities}
        findings = []

        if "STUDENT_ID" in types and "EMAIL_ADDRESS" in types:
            findings.append("COMPOSITE_STUDENT_ID_EMAIL")

        if ("PHONE_NUMBER" in types or "PK_PHONE" in types) and "PERSON" in types:
            findings.append("COMPOSITE_NAME_PHONE")

        if "API_KEY" in types and ("EMAIL_ADDRESS" in types or "PERSON" in types):
            findings.append("COMPOSITE_IDENTITY_SECRET")

        return findings

    def anonymize(self, text: str, entities: List[Dict[str, Any]]) -> str:
        analyzer_results = []

        # Re-analyze to get Presidio RecognizerResult objects.
        results = self.analyzer.analyze(
            text=text,
            language="en",
            score_threshold=self.entity_threshold
        )

        operators = {}
        for entity_type, placeholder in PLACEHOLDER_MAP.items():
            operators[entity_type] = OperatorConfig(
                "replace",
                {"new_value": placeholder}
            )

        anonymized = self.anonymizer.anonymize(
            text=text,
            analyzer_results=results,
            operators=operators
        )

        return anonymized.text