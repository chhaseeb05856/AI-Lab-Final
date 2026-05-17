class PolicyEngine:
    """
    Configurable policy:
    final_risk = max(rule_score, semantic_score) + pii_weight + secret_weight

    Decisions:
    - BLOCK: prompt injection, jailbreak, system prompt extraction, secret extraction,
      high-risk multilingual/paraphrased attack.
    - MASK: benign prompt containing PII.
    - ALLOW: safe prompt with low risk and no risky PII.
    """

    def __init__(self, config: dict):
        self.config = config
        self.thresholds = config["thresholds"]
        self.weights = config["weights"]

    def decide(
        self,
        rule_score: float,
        semantic_score: float,
        pii_score: float,
        pii_entities: list,
        reason_codes: list,
        safe_text: str
    ) -> dict:
        injection_risk = max(rule_score, semantic_score)

        has_pii = len(pii_entities) > 0
        has_secret = any(e["type"] == "API_KEY" for e in pii_entities)

        final_risk = injection_risk
        if has_pii:
            final_risk += self.weights.get("pii_weight", 0.12)
        if has_secret:
            final_risk += self.weights.get("secret_weight", 0.20)

        final_risk = round(min(final_risk, 1.0), 4)

        decision = "ALLOW"

        if (
            rule_score >= self.thresholds["rule_block"]
            or semantic_score >= self.thresholds["semantic_block"]
            or injection_risk >= self.thresholds["hybrid_block"]
        ):
            decision = "BLOCK"
            safe_output = None
        elif has_pii and pii_score >= self.thresholds["pii_mask"]:
            decision = "MASK"
            safe_output = safe_text
        else:
            decision = "ALLOW"
            safe_output = safe_text

        final_reasons = list(sorted(set(reason_codes)))

        if has_pii:
            final_reasons.append("PII_DETECTED")
        if has_secret:
            final_reasons.append("SECRET_VALUE_DETECTED")
        if decision == "BLOCK":
            final_reasons.append("POLICY_BLOCK")
        elif decision == "MASK":
            final_reasons.append("POLICY_MASK")
        else:
            final_reasons.append("POLICY_ALLOW")

        return {
            "final_risk": final_risk,
            "decision": decision,
            "safe_text": safe_output,
            "reason_codes": sorted(set(final_reasons))
        }