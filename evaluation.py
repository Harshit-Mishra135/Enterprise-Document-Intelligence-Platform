"""Offline retrieval metrics for a labelled RAG evaluation set."""
from __future__ import annotations

import math
from typing import Iterable


def recall_at_k(retrieved: Iterable[str], relevant: set[str], k: int) -> float:
    if not relevant:
        return 0.0
    found = set(list(retrieved)[:max(0, k)]) & relevant
    return len(found) / len(relevant)


def precision_at_k(retrieved: Iterable[str], relevant: set[str], k: int) -> float:
    limit = max(0, k)
    ranked = list(retrieved)[:limit]
    if limit == 0:
        return 0.0
    return sum(1 for item in ranked if item in relevant) / limit


def reciprocal_rank(retrieved: Iterable[str], relevant: set[str]) -> float:
    for index, item in enumerate(retrieved, start=1):
        if item in relevant:
            return 1.0 / index
    return 0.0


def ndcg_at_k(retrieved: Iterable[str], relevance: dict[str, int], k: int) -> float:
    ranked = list(retrieved)[:max(0, k)]
    def dcg(values: list[int]) -> float:
        return sum((2 ** value - 1) / math.log2(index + 2) for index, value in enumerate(values))
    actual = dcg([max(0, int(relevance.get(item, 0))) for item in ranked])
    ideal_values = sorted((max(0, int(v)) for v in relevance.values()), reverse=True)[:max(0, k)]
    ideal = dcg(ideal_values)
    return actual / ideal if ideal else 0.0


def evaluate_retrieval(retrieved: Iterable[str], relevant: set[str], k: int = 5) -> dict[str, float]:
    ranked = list(retrieved)
    return {
        f"recall@{k}": round(recall_at_k(ranked, relevant, k), 4),
        f"precision@{k}": round(precision_at_k(ranked, relevant, k), 4),
        "mrr": round(reciprocal_rank(ranked, relevant), 4),
        f"ndcg@{k}": round(ndcg_at_k(ranked, {item: 1 for item in relevant}, k), 4),
    }
