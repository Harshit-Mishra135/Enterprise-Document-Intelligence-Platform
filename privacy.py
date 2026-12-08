"""Local privacy screening before LLM calls and in document-topic analytics.

The built-in regex patterns are a conservative baseline, not de-identification.
For a production deployment, enable the optional Presidio + local spaCy model
pipeline and validate recognisers on representative, approved data.
"""
from __future__ import annotations
import os
import re
from functools import lru_cache

_PATTERNS = [
    (re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", re.I), "[REDACTED_PAN]"),
    (re.compile(r"\b(?:aadhaar|uid|uidai)(?:\s*(?:no|number|id))?\s*[:#-]?\s*\d{4}[ -]?\d{4}[ -]?\d{4}\b", re.I), "[REDACTED_ID_NUMBER]"),
    (re.compile(r"\b(?:mrn|medical record (?:no|number)|patient (?:id|identifier))\s*[:#-]?\s*[A-Z0-9-]{5,24}\b", re.I), "[REDACTED_MEDICAL_ID]"),
    (re.compile(r"\b(?:bank account|account no\.?|a/c no\.?)\s*[:#-]?\s*\d{8,18}\b", re.I), "[REDACTED_ACCOUNT_NUMBER]"),
    (re.compile(r"\b(?:insurance member id|member id|policy number)\s*[:#-]?\s*[A-Z0-9-]{5,24}\b", re.I), "[REDACTED_POLICY_ID]"),
    (re.compile(r"\b(?:ifsc)\s*[:#-]?\s*[A-Z]{4}0[A-Z0-9]{6}\b", re.I), "[REDACTED_IFSC]"),
    (re.compile(r"\b(?:swift|bic)\s*(?:code)?\s*[:#-]?\s*[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b", re.I), "[REDACTED_SWIFT]"),
    (re.compile(r"\b(?:passport|passport no|passport number)\s*[:#-]?\s*[A-Z][0-9]{7}\b", re.I), "[REDACTED_PASSPORT]"),
    (re.compile(r"\b(?:dob|date of birth)\s*[:#-]?\s*(?:\d{1,2}[/-]){2}\d{2,4}\b", re.I), "[REDACTED_DATE_OF_BIRTH]"),
    (re.compile(r"\b(?:\+91[ -]?)?[6-9]\d{9}\b"), "[REDACTED_PHONE]"),
    (re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I), "[REDACTED_EMAIL]"),
]
_CARD_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


def _luhn_valid(number: str) -> bool:
    digits=[int(x) for x in number if x.isdigit()]
    if not 13 <= len(digits) <= 19:return False
    total=0; parity=len(digits)%2
    for i,digit in enumerate(digits):
        if i%2==parity:
            digit*=2
            if digit>9:digit-=9
        total+=digit
    return total%10==0


@lru_cache(maxsize=1)
def _presidio_components():
    if os.getenv("PRESIDIO_DLP_ENABLED", "false").lower() not in {"1", "true", "yes"}:
        return None, None, None
    try:
        from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
        from presidio_analyzer.nlp_engine import NlpEngineProvider
        from presidio_anonymizer import AnonymizerEngine
        from presidio_anonymizer.entities import OperatorConfig
    except ImportError as exc:
        raise RuntimeError("PRESIDIO_DLP_ENABLED=true requires presidio-analyzer and presidio-anonymizer.") from exc
    model_name=os.getenv("PRESIDIO_SPACY_MODEL", "en_core_web_sm").strip()
    config={"nlp_engine_name":"spacy","models":[{"lang_code":"en","model_name":model_name}]}
    try:
        nlp=NlpEngineProvider(nlp_configuration=config).create_engine()
        analyzer=AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
        custom=[
            ("IN_PAN",r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
            ("IN_AADHAAR",r"\b(?:aadhaar|uid|uidai)(?:\s*(?:no|number|id))?\s*[:#-]?\s*\d{4}[ -]?\d{4}[ -]?\d{4}\b"),
            ("MEDICAL_RECORD_ID",r"\b(?:MRN|medical record (?:no|number)|patient (?:id|identifier))\s*[:#-]?\s*[A-Z0-9-]{5,24}\b"),
            ("BANK_ACCOUNT",r"\b(?:bank account|account no\.?|a/c no\.?)\s*[:#-]?\s*\d{8,18}\b"),
            ("INSURANCE_POLICY",r"\b(?:insurance member id|member id|policy number)\s*[:#-]?\s*[A-Z0-9-]{5,24}\b"),
        ]
        for entity,pattern in custom:
            analyzer.registry.add_recognizer(PatternRecognizer(
                supported_entity=entity,
                patterns=[Pattern(name=entity.lower(),regex=pattern,score=0.86)],
                supported_language="en"))
        anonymizer=AnonymizerEngine()
        return (analyzer, anonymizer, OperatorConfig)
    except Exception as exc:
        raise RuntimeError(f"Presidio DLP could not initialise. Check the local spaCy model {model_name!r}.") from exc


def assert_dlp_ready() -> None:
    """Fail production startup if advanced local DLP is required but unavailable."""
    analyzer, anonymizer, _ = _presidio_components()
    if analyzer is None or anonymizer is None:
        raise RuntimeError("Production requires PRESIDIO_DLP_ENABLED=true and a validated local spaCy model.")
    # Exercise both recogniser and anonymiser on a synthetic canary.
    sample="Patient MRN: TEST-12345 and email test@example.invalid"
    result=analyzer.analyze(text=sample,language="en")
    anonymized=anonymizer.anonymize(text=sample,analyzer_results=result)
    if not anonymized.text or "TEST-12345" in anonymized.text or "test@example.invalid" in anonymized.text:
        raise RuntimeError("Presidio DLP self-test failed to redact the synthetic canary.")


def redact_sensitive_text(value: str) -> str:
    text = str(value or "")
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    text = _CARD_CANDIDATE.sub(lambda match: "[REDACTED_CARD_NUMBER]" if _luhn_valid(match.group(0)) else match.group(0), text)
    analyzer, anonymizer, operator_config = _presidio_components()
    if analyzer is not None and anonymizer is not None:
        results=analyzer.analyze(text=text,language="en")
        if results:
            text=anonymizer.anonymize(
                text=text,
                analyzer_results=results,
                operators={"DEFAULT":operator_config("replace",{"new_value":"[REDACTED]"})},
            ).text
    return text


def redact_contexts(contexts: list[dict]) -> list[dict]:
    safe=[]
    for item in contexts:
        copied=dict(item)
        copied["text"]=redact_sensitive_text(copied.get("text", ""))
        safe.append(copied)
    return safe
