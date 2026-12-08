"""Lightweight domain routing and evidence checks for finance and healthcare.

These are transparent heuristics for a research prototype, not medical/financial
expert systems or calibrated factuality classifiers.
"""
from __future__ import annotations

import re
from typing import Any

FINANCE_TERMS = {
    "revenue", "profit", "loss", "balance sheet", "cash flow", "ebitda", "assets",
    "liabilities", "equity", "annual report", "quarterly", "sec filing", "10-k",
    "10-q", "dividend", "interest rate", "loan", "credit", "capital", "financial",
    "ratio", "margin", "debt", "turnover", "valuation",
}
HEALTHCARE_TERMS = {
    "patient", "clinical", "healthcare", "medical", "diagnosis", "symptom", "disease",
    "treatment", "clinical guideline", "trial", "medication", "dosage", "contraindication",
    "hospital", "therapy", "blood pressure", "diabetes", "cancer", "infection",
}
NEGATION_TERMS = ("no", "not", "never", "denies", "without", "negative for", "absence of", " ruled out")


def classify_domain(text: str, explicit_domain: str | None = None) -> str:
    if explicit_domain:
        value = explicit_domain.strip().lower()
        if value in {"finance", "healthcare", "general"}:
            return value
        raise ValueError("domain must be one of: finance, healthcare, general")
    lowered = (text or "").lower()
    finance_score = sum(1 for term in FINANCE_TERMS if term in lowered)
    healthcare_score = sum(1 for term in HEALTHCARE_TERMS if term in lowered)
    if finance_score > healthcare_score and finance_score:
        return "finance"
    if healthcare_score > finance_score and healthcare_score:
        return "healthcare"
    return "general"


def classify_query_intent(query: str, domain: str = "general") -> str:
    q = (query or "").lower()
    if any(word in q for word in ("compare", "difference", "versus", "vs.", "between")):
        return "comparison"
    if any(word in q for word in ("calculate", "compute", "percentage", "ratio", "total", "sum")):
        return "calculation" if domain == "finance" else "quantitative_question"
    if any(word in q for word in ("trend", "over time", "year-on-year", "year over year")):
        return "trend"
    if any(word in q for word in ("summarize", "summary", "overview")):
        return "summary"
    return "fact_lookup"


def find_negation_markers(text: str) -> list[str]:
    lowered = (text or "").lower()
    return [marker.strip() for marker in NEGATION_TERMS if marker in lowered]


def _content_words(text: str) -> set[str]:
    stop = {"the", "and", "for", "that", "with", "from", "this", "was", "were", "are", "has", "have", "had", "into", "about", "what", "which", "when", "where", "does", "did", "not"}
    return {w for w in re.findall(r"[a-zA-Z0-9%.$-]+", (text or "").lower()) if len(w) > 2 and w not in stop}


def verify_answer_evidence(answer: str, contexts: list[dict[str, Any]], domain: str = "general") -> dict[str, Any]:
    """Heuristic sentence-to-chunk overlap. Results are review signals, not proof."""
    context_sets = []
    for item in contexts:
        text = item.get("text", "")
        context_sets.append((item, _content_words(text)))

    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", answer or "") if s.strip()]
    checks = []
    unsupported_numbers: list[str] = []
    evidence_number_text = " ".join(item.get("text", "") for item in contexts)
    number_pattern = r"(?<!\w)\(?-?\d+(?:[,.]\d+)*(?:\.\d+)?%?\)?"
    evidence_numbers = set(re.findall(number_pattern, evidence_number_text))

    for sentence in sentences:
        words = _content_words(sentence)
        best_overlap = 0.0
        best_source = None
        for item, source_words in context_sets:
            if not words:
                overlap = 0.0
            else:
                overlap = len(words & source_words) / len(words)
            if overlap > best_overlap:
                best_overlap, best_source = overlap, item
        checks.append({
            "claim": sentence,
            "status": "matched_terms" if best_overlap >= 0.25 else "needs_review",
            "term_overlap": round(best_overlap, 3),
            "matched_source": ({"source": best_source.get("source"), "page": best_source.get("page")}
                               if best_source else None),
        })
        # Ignore page numbers inside common citation formats before screening figures.
        numeric_sentence = re.sub(r"\[[^\]]*(?:p\.|page)\s*\d+[^\]]*\]", "", sentence, flags=re.IGNORECASE)
        numeric_sentence = re.sub(r"\([^)]*(?:p\.|page)\s*\d+[^)]*\)", "", numeric_sentence, flags=re.IGNORECASE)
        for number in re.findall(number_pattern, numeric_sentence):
            if number not in evidence_numbers:
                unsupported_numbers.append(number)

    result: dict[str, Any] = {
        "method": "heuristic_term_overlap_not_entailment",
        "claims": checks,
        "claims_needing_review": sum(c["status"] == "needs_review" for c in checks),
        "unsupported_numeric_tokens": sorted(set(unsupported_numbers)),
        "warning": "This is an automated screening heuristic, not a guarantee that a claim is true or supported.",
    }
    if domain == "healthcare":
        passages_with_negation = []
        for item in contexts:
            markers = find_negation_markers(item.get("text", ""))
            if markers:
                passages_with_negation.append({"source": item.get("source"), "page": item.get("page"), "markers": markers})
        result["negation_review"] = passages_with_negation
        result["medical_safety_note"] = "For research and information retrieval only; not a diagnosis or treatment recommendation."
    return result


def build_domain_instructions(domain: str, intent: str) -> str:
    common = (
        f"The query intent is {intent}. Answer only from the supplied evidence. "
        "Separate facts from calculations or interpretation. Cite factual statements using [source, p. N]. "
        "If sources disagree, describe the disagreement and cite both sources. "
        "If the evidence is insufficient, say so explicitly. Do not invent citations or facts."
    )
    if domain == "finance":
        return common + " For financial values, preserve units, currency, reporting period and whether values are consolidated or standalone. Do not calculate a ratio unless the required inputs are present; show the formula and inputs."
    if domain == "healthcare":
        return common + " Carefully preserve negation, uncertainty, population and guideline date. Do not diagnose, prescribe, or recommend patient-specific treatment. If the context contains conflicting or incomplete clinical information, state that limitation clearly."
    return common
