# DocuSense AI frontend

## Install

The new interface is already placed at `templates/index.html` and is served automatically by the Flask `index()` route.

## Run

```powershell
python app.py
```

Open `http://127.0.0.1:5000`.

## Main interactions

- **Ask your documents:** choose Auto, Finance, Healthcare or General; select documents in the left scope list; attach several PDFs using the paperclip beside the message box; remove individual attachments before sending; submit a question and files together, or send files alone to index them.
- **Knowledge library:** upload multiple PDFs in one selection or drag-and-drop; set domain/type/version, inspect summaries and remove indexed documents.
- **Conversation history:** open previous sessions; their messages load from the `/api/sessions/<id>/messages` endpoint.
- **Source inspection:** inline `[C1]` citations and source chips open the cited passage, show its filename/page, and highlight the retrieved evidence in reconstructed page text.
- **Settings:** adjust Top-K and temperature.
- **Export:** download the current session as Markdown.

The animated orbit visual is built with CSS. No separate image file is needed. The page loads Lucide icons and Google Fonts from CDNs, so those visual assets require internet access; the app APIs themselves are local Flask routes.

- **Batch upload:** the composer sends repeated `files` fields to `/api/upload/batch`; each PDF is indexed independently and the UI reports per-file failures. Defaults: up to 10 files, 25 MB per file, 100 MB combined.

- **Cross-document synthesis:** Auto domain searches across all uploaded PDFs in the active document scope; the model is prompted to combine evidence, point out agreement/conflicts, and cite each factual claim. Explicit Finance or Healthcare selection narrows the scope to that domain.
