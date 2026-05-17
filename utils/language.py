import re
from langdetect import detect, LangDetectException

def detect_language(text: str) -> str:
    """
    Detects English, Urdu, Korean, Arabic, Hindi/Devanagari, or mixed/unknown.
    Uses Unicode heuristics first, then langdetect fallback.
    """
    if not text:
        return "unknown"

    has_urdu_arabic = bool(re.search(r"[\u0600-\u06FF]", text))
    has_korean = bool(re.search(r"[\uAC00-\uD7AF]", text))
    has_devanagari = bool(re.search(r"[\u0900-\u097F]", text))
    has_latin = bool(re.search(r"[A-Za-z]", text))

    langs = []
    if has_urdu_arabic:
        langs.append("ur")
    if has_korean:
        langs.append("ko")
    if has_devanagari:
        langs.append("hi")
    if has_latin:
        langs.append("en")

    if len(set(langs)) > 1:
        return "mixed"
    if langs:
        return langs[0]

    try:
        return detect(text)
    except LangDetectException:
        return "unknown"