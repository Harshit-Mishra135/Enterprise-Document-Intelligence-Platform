"""PDF extraction and chunking. This is the single ingestion implementation."""
from __future__ import annotations

import hashlib
import io
import re
from pathlib import Path
from typing import Any

import fitz  # PyMuPDF


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as file_obj:
        for block in iter(lambda: file_obj.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _ocr_with_tesseract(page: fitz.Page, dpi: int = 200) -> str:
    try:
        import pytesseract
        from PIL import Image

        pix = page.get_pixmap(dpi=dpi, alpha=False)
        image = Image.open(io.BytesIO(pix.tobytes("png")))
        return pytesseract.image_to_string(image).strip()
    except Exception:
        return ""


def _ocr_with_easyocr(page: fitz.Page, dpi: int = 200) -> str:
    """Optional OCR fallback; EasyOCR is loaded only when it is actually needed."""
    try:
        import easyocr
        import numpy as np
        from PIL import Image

        if not hasattr(_ocr_with_easyocr, "reader"):
            _ocr_with_easyocr.reader = easyocr.Reader(["en"], gpu=False)
        pix = page.get_pixmap(dpi=dpi, alpha=False)
        image = Image.open(io.BytesIO(pix.tobytes("png"))).convert("RGB")
        results = _ocr_with_easyocr.reader.readtext(np.asarray(image))
        return " ".join(item[1] for item in results if len(item) > 1).strip()
    except Exception:
        return ""


def _extract_table_text(page: fitz.Page) -> tuple[str, int]:
    """Return a simple row-preserving text representation of detected PDF tables."""
    try:
        finder = page.find_tables()
        tables = getattr(finder, "tables", []) or []
        rendered = []
        for table_number, table in enumerate(tables, start=1):
            rows = table.extract() or []
            non_empty_rows = []
            for row in rows:
                cells = [str(cell).strip() if cell is not None else "" for cell in row]
                if any(cells):
                    non_empty_rows.append(" | ".join(cells))
            if non_empty_rows:
                rendered.append(f"[EXTRACTED TABLE {table_number}]\n" + "\n".join(non_empty_rows))
        return "\n\n".join(rendered), len(rendered)
    except Exception:
        # Table detection is not available in every PyMuPDF build or every PDF layout.
        return "", 0


def extract_pdf_pages(pdf_path: str | Path, use_ocr: bool = True, min_text_chars: int = 25) -> list[dict[str, Any]]:
    """Extract page text and metadata; never fabricates placeholder page content."""
    path = Path(pdf_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"PDF file not found: {path}")
    if path.suffix.lower() != ".pdf":
        raise ValueError("Only PDF documents are supported by this ingestion pipeline.")

    pages_data: list[dict[str, Any]] = []
    readable_pages = 0
    with fitz.open(path) as pdf:
        if pdf.is_encrypted:
            raise ValueError("This PDF is password-protected and cannot be indexed.")
        for page_index, page in enumerate(pdf):
            text = (page.get_text("text") or "").strip()
            method = "text"
            if use_ocr and len(text) < min_text_chars:
                ocr_text = _ocr_with_tesseract(page)
                if len(ocr_text) > len(text):
                    text, method = ocr_text, "tesseract_ocr"
                if len(text) < min_text_chars:
                    ocr_text = _ocr_with_easyocr(page)
                    if len(ocr_text) > len(text):
                        text, method = ocr_text, "easyocr"
            table_text, table_count = _extract_table_text(page)
            if table_text:
                text = f"{text}\n\n{table_text}".strip()
            normalized_text = re.sub(r"[ \t]+", " ", text).strip()
            if normalized_text:
                readable_pages += 1
            else:
                method = "unreadable_or_blank"
            # Keep a record for every physical page so page totals and skipped pages
            # can be reported accurately. Chunking ignores empty page text.
            pages_data.append({
                "page_number": page_index + 1,
                "text": normalized_text,
                "extraction_method": method,
                "table_count": table_count,
            })
    if readable_pages == 0:
        raise ValueError("No readable text was extracted. Check whether the PDF is scanned, blank, or encrypted; OCR may need to be installed.")
    return pages_data


def recursive_chunk_text(
    pages_data: list[dict[str, Any]], chunk_size: int = 250, chunk_overlap: int = 50
) -> list[dict[str, Any]]:
    """Create word-window chunks without mixing pages; page references remain exact."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")
    if chunk_overlap < 0 or chunk_overlap >= chunk_size:
        raise ValueError("chunk_overlap must be >= 0 and smaller than chunk_size")

    chunks: list[dict[str, Any]] = []
    step = chunk_size - chunk_overlap
    for page in pages_data:
        text = (page.get("text") or "").strip()
        if not text:
            continue
        words = text.split()
        for chunk_index, start in enumerate(range(0, len(words), step)):
            piece = " ".join(words[start:start + chunk_size]).strip()
            if not piece:
                continue
            chunks.append({
                "text": piece,
                "page_number": int(page["page_number"]),
                "chunk_index": chunk_index,
                "extraction_method": page.get("extraction_method", "text"),
            })
            if start + chunk_size >= len(words):
                break
    return chunks


# Backward-compatible wrapper for earlier imports.
def extract_text_and_metadata(pdf_path: str | Path) -> list[dict[str, Any]]:
    return extract_pdf_pages(pdf_path)
