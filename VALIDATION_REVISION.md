# DocuSense AI technical revision — 7 December 2026

Changes relative to the supplied November source:
- Use a valid temporary .pdf extension while retaining validation and stale-file cleanup.
- Require explicit authorised user and document scope in the evaluation CLI; fail closed on missing or inaccessible scope.
- Add stage timing to ingestion, retrieval, non-streamed and streamed query responses.
- Preserve Flask request context while streaming and use the actual returned server conversation ID in the frontend.
- Add a repeatable integration harness, measured results, labelled queries and live local screenshots.

## Reproduce
Use an isolated Python 3.12 environment. Install the project dependencies (`python -m pip install -r requirements.txt -r requirements-dev.txt`) and install the Tesseract executable with English language data. Run from the project root:

```
python -m unittest discover -s tests -v
python validation/offline_integration.py --output ./offline-results
```

For optional browser validation: install Playwright and Chromium (`python -m pip install playwright`, `python -m playwright install chromium`), then add `--browser` to the integration command. Optionally pass `--browser-executable /path/to/chromium`.

The offline harness generates a fresh synthetic corpus and random test credentials in a disposable runtime directory. Never use a production environment or corpus for this harness. It does not ship the DB or secrets from the tested run. Review original README, production deployment and security guidance before configuring a production deployment. The original VALIDATION_REPORT.md is historical; the new validation/results/technical_results.json and unit_tests.txt supersede its runtime-test status for this revision.

## Verified scope and limitations
28 original unit tests and 24 offline integration checks passed; a real local Chromium browser workflow passed. Actual Flask, SQLite, ChromaDB, BM25, PyMuPDF and Tesseract were used. To isolate integration from unavailable model download and LLM credentials, the offline harness substitutes a deterministic 384-dimensional hashed-token encoder and controlled local generation fixture; reranking is disabled. These substitutions are confined to the test harness, not the production code. The small eight-query labelled corpus and timing values are not production-model benchmarks. Citation provenance is not semantic claim support. No external provider, production load, compliance or independent security assurance was tested. The UI screenshots contain synthetic documents only.
