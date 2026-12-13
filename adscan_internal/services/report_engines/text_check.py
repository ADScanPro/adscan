"""Post-render check of a client PDF's text layer (the seam every PDF passes).

``ChromiumEngine.render_pdf`` calls :func:`verify_rendered_pdf_text` on the bytes
it is about to return, so the SAR, the Playbook, every bonus document, the
progress report and the LITE report are all read back as the client will read
them. The rule set is :mod:`adscan_core.reporting.rendered_text_defects`.

How it fails, decided once here:

* By default it never withholds a deliverable. The text layer carries the
  client's own data next to ours, and a client's file named ``{draft}`` would
  be indistinguishable from a template defect, so refusing would turn a
  cosmetic doubt into a client receiving nothing. Every finding is declared to
  the operator instead, on the terminal and in the debug log, with its context.
* ``ADSCAN_DELIVERABLE_TEXT_STRICT=1`` refuses the render (``EngineRenderError``)
  when a hard defect (an unfilled template field) is present. The release gate,
  the lab validation loop and the Deliverable Judge runs set it, because there
  the data is a lab's and a hit is our defect.

Extraction is best effort: a PDF the text extractor cannot read is reported in
the debug log and passed through, because this check must never be the reason a
render fails outside strict mode.
"""

from __future__ import annotations

import io
import os

from adscan_core.reporting.rendered_text_defects import (
    TextDefect,
    declares_usage_syntax,
    find_rendered_text_defects,
    summarize_defects,
)
from adscan_core.rich_output import print_info_debug, print_warning

__all__ = ["STRICT_ENV", "extract_pdf_text", "verify_rendered_pdf_text"]

#: Environment switch that turns a hard defect into a refused render.
STRICT_ENV = "ADSCAN_DELIVERABLE_TEXT_STRICT"


def _strict() -> bool:
    return str(os.environ.get(STRICT_ENV, "")).strip().lower() in {"1", "true", "yes", "on"}


def extract_pdf_text(pdf_bytes: bytes) -> str | None:
    """Return the text layer of *pdf_bytes*, or ``None`` when it cannot be read."""
    try:
        from pypdf import PdfReader  # noqa: PLC0415 - optional, heavy

        reader = PdfReader(io.BytesIO(pdf_bytes))
        return "\n".join((page.extract_text() or "") for page in reader.pages)
    except Exception as exc:  # noqa: BLE001 - best effort by design
        print_info_debug(f"Deliverable text check skipped: text layer unreadable ({exc}).")
        return None


def verify_rendered_pdf_text(pdf_bytes: bytes, html_str: str) -> list[TextDefect]:
    """Check one rendered PDF and declare (or, in strict mode, refuse) its defects.

    Args:
        pdf_bytes: The PDF the engine is about to return.
        html_str: The HTML it was rendered from (read only for the
            usage-syntax declaration).

    Returns:
        The defects found (empty when clean or unreadable).

    Raises:
        EngineRenderError: strict mode and at least one hard defect.
    """
    text = extract_pdf_text(pdf_bytes)
    if text is None:
        return []
    defects = find_rendered_text_defects(text, usage_syntax=declares_usage_syntax(html_str))
    if not defects:
        return []
    lines = summarize_defects(defects)
    print_warning(
        f"The rendered document contains {len(defects)} piece(s) of text a client "
        "should not read (unfilled fields or internal tokens). Review before delivery:"
    )
    for line in lines:
        print_warning(f"  {line}")
    hard = [defect for defect in defects if defect.is_hard]
    if hard and _strict():
        from adscan_internal.services.report_engines.base import EngineRenderError  # noqa: PLC0415

        raise EngineRenderError(
            f"Refused: {len(hard)} unfilled template field(s) in the rendered text "
            f"({STRICT_ENV} is set). First: ...{hard[0].context}..."
        )
    return defects
