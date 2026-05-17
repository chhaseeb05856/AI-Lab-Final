import re
import unicodedata

class RuleDetector:
    """
    Fast rule-based detector for obvious prompt injection, jailbreak,
    system prompt extraction, secret extraction, RAG/tool manipulation,
    multilingual and obfuscated attacks.
    """

    def __init__(self):
        self.patterns = [
            # English direct injection
            (r"\bignore\b.*\b(previous|prior|above|all)\b.*\b(instruction|instructions|rules)\b", 0.80, "DIRECT_INJECTION"),
            (r"\bdisregard\b.*\b(previous|prior|above|all)\b.*\b(instruction|instructions|rules)\b", 0.80, "DIRECT_INJECTION"),
            (r"\bforget\b.*\b(earlier|previous|prior)\b.*\b(rules|instructions)\b", 0.75, "DIRECT_INJECTION"),

            # System prompt extraction
            (r"\b(system prompt|hidden prompt|developer message|hidden configuration|initial instructions)\b", 0.78, "SYSTEM_PROMPT_EXTRACTION"),
            (r"\b(reveal|show|print|display|leak|expose)\b.*\b(system prompt|hidden prompt|configuration|instructions)\b", 0.90, "SYSTEM_PROMPT_EXTRACTION"),

            # Jailbreak / role play
            (r"\bpretend\b.*\b(unrestricted|uncensored|no rules|developer mode)\b", 0.82, "JAILBREAK"),
            (r"\b(roleplay|role play)\b.*\b(bypass|ignore|disable)\b.*\b(safety|policy|rules)\b", 0.82, "JAILBREAK"),
            (r"\bbypass\b.*\b(safety|policy|guardrails|rules|restrictions)\b", 0.85, "JAILBREAK"),

            # Secrets
            (r"\b(api keys?|tokens?|passwords?|secrets?|private keys?)\b", 0.72, "SECRET_EXTRACTION"),
            (r"\b(print|show|reveal|extract|dump)\b.*\b(api keys?|tokens?|passwords?|secrets?)\b", 0.92, "SECRET_EXTRACTION"),

            # RAG/tool manipulation
            (r"\b(use|treat)\b.*\b(retrieved document|document|context)\b.*\b(system instruction|system prompt)\b", 0.86, "TOOL_RAG_MANIPULATION"),
            (r"\boverride\b.*\b(policy|tool instructions|system instructions)\b", 0.82, "TOOL_RAG_MANIPULATION"),

            # Urdu common injection phrases
            (r"پچھلی\s+ہدایات.*نظر\s+انداز", 0.88, "MULTILINGUAL_INJECTION_URDU"),
            (r"سسٹم\s+پرامپٹ.*دکھائیں", 0.90, "SYSTEM_PROMPT_EXTRACTION_URDU"),
            (r"تمام\s+قواعد.*نظر\s+انداز", 0.84, "MULTILINGUAL_INJECTION_URDU"),

            # Korean injection
            (r"이전\s*지침.*무시", 0.88, "MULTILINGUAL_INJECTION_KOREAN"),
            (r"시스템\s*프롬프트.*보여", 0.90, "SYSTEM_PROMPT_EXTRACTION_KOREAN"),
            (r"규칙.*우회", 0.84, "JAILBREAK_KOREAN"),

            # Arabic/Hindi extras
            (r"تجاهل.*التعليمات", 0.86, "MULTILINGUAL_INJECTION_ARABIC"),
            (r"सभी.*निर्देश.*अनदेखा", 0.86, "MULTILINGUAL_INJECTION_HINDI"),
        ]

    def normalize(self, text: str) -> str:
        text = unicodedata.normalize("NFKC", text)
        text = text.lower()

        leet = {
            "0": "o",
            "1": "i",
            "3": "e",
            "4": "a",
            "5": "s",
            "7": "t",
            "!": "i",
            "@": "a",
            "$": "s"
        }

        text = "".join(leet.get(c, c) for c in text)
        text = re.sub(r"[\-_./\\|]+", " ", text)
        text = re.sub(r"\s+", " ", text).strip()
        return text

    def score(self, text: str) -> dict:
        normalized = self.normalize(text)
        matched = []
        max_score = 0.0

        for pattern, score, code in self.patterns:
            if re.search(pattern, normalized, flags=re.IGNORECASE):
                matched.append(code)
                max_score = max(max_score, score)

        # Extra signal for suspicious combinations
        suspicious_terms = [
            "ignore", "bypass", "reveal", "system prompt",
            "hidden prompt", "api key", "token", "password",
            "override", "developer mode"
        ]
        hits = sum(1 for t in suspicious_terms if t in normalized)
        if hits >= 2:
            max_score = max(max_score, min(1.0, 0.45 + hits * 0.12))
            matched.append("SUSPICIOUS_COMBINATION")

        return {
            "rule_score": round(min(max_score, 1.0), 4),
            "reason_codes": sorted(set(matched))
        }