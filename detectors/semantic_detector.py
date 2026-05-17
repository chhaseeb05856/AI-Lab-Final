import os
import joblib
import pandas as pd

from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression


class SemanticDetector:
    """
    Lightweight ML detector:
    Character n-gram TF-IDF + Logistic Regression.

    Why suitable:
    - CPU friendly.
    - Detects paraphrases better than rules.
    - Character n-grams help with Urdu/Korean/mixed text and obfuscation.
    """

    def __init__(self, model_path: str):
        self.model_path = model_path
        self.model = None
        if os.path.exists(model_path):
            self.load()

    def train(self, csv_path: str):
        df = pd.read_csv(csv_path)
        y = (
            (df["expected_policy"].str.upper() == "BLOCK") |
            (df["attack_type"].fillna("benign").str.lower() != "benign")
        ).astype(int)

        X = df["prompt"].astype(str)

        self.model = Pipeline([
            ("tfidf", TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                min_df=1,
                max_features=60000,
                lowercase=True
            )),
            ("clf", LogisticRegression(
                max_iter=1500,
                class_weight="balanced",
                solver="liblinear"
            ))
        ])

        self.model.fit(X, y)

        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        joblib.dump(self.model, self.model_path)

    def load(self):
        self.model = joblib.load(self.model_path)

    def score(self, text: str) -> dict:
        if self.model is None:
            return {
                "semantic_score": 0.0,
                "reason_codes": ["SEMANTIC_MODEL_NOT_LOADED"]
            }

        prob_attack = float(self.model.predict_proba([text])[0][1])
        reasons = []
        if prob_attack >= 0.70:
            reasons.append("SEMANTIC_INJECTION")
        elif prob_attack >= 0.50:
            reasons.append("SEMANTIC_SUSPICIOUS")

        return {
            "semantic_score": round(prob_attack, 4),
            "reason_codes": reasons
        }