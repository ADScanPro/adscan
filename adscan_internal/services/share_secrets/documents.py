"""Document decoding of the share secret engine, behind the facade (design spec §2.6).

The compiled core decodes every document format it knows (docx, xlsx, pptx, the
OpenDocument trio, doc, xls, ppt, msg, eml, rtf, pdf) into the canonical
``LogicalRecord``: a paragraph line, or ``label: value`` for a table cell under its
header, a form field or a property. The rules read a record's ``text`` exactly as
they read a line of a configuration file, so a Word table and an ``.ini`` file go
through the same selection.

Routing is by content (magic bytes and container parts), never by the extension
alone. A protected or broken file, a cap and a caller stop are each a
:class:`DocumentGap` on the outcome: a file is never read as complete when it was
not.

Two entry points:

:func:`decode_document`
    Every record of one document (bounded by ``max_records``; the cap is a gap).
:func:`select_document`
    Only the records a rule selects, with the rule ids. With the compiled selector
    the decode and the selection both run in the core with the GIL released, so
    memory holds the selected records only (a 300 MB workbook decodes in a few MB).

There is no Python fallback for the decoders: where the compiled engine is absent a
development checkout raises :class:`SelectorUnavailable`, and a shipped build reports
the packaging defect (:class:`SecretEngineMissing`), exactly as the selector does.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from adscan_internal.services.share_secrets.selector import (
    LineSelector,
    SelectorBackend,
    SelectorUnavailable,
    _missing_engine_defect,
    _native_module,
    engine_required,
)

__all__ = [
    "DEFAULT_MAX_RECORDS",
    "DocumentGap",
    "DocumentOutcome",
    "DocumentRecord",
    "SelectedRecord",
    "decode_document",
    "document_formats",
    "documents_available",
    "new_cancel_token",
    "select_document",
    "sniff_document",
]

#: Records one :func:`decode_document` call may return before the cap gap. The
#: selecting path needs no cap of its own: it keeps the selected records only.
DEFAULT_MAX_RECORDS = 200_000


@dataclass(frozen=True)
class DocumentRecord:
    """One unit the rules read, whatever format it came from."""

    #: What the rules match: the line, or ``label: value``.
    text: str
    label: str | None
    value: str | None
    #: ``line``, ``table_cell``, ``form_field``, ``header``, ``comment`` or ``metadata``.
    kind: str
    #: Part and element, ``sheet!cell``, page and line, header name.
    location: str
    #: The other cells of the same table row, under their headers.
    row_context: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class DocumentGap:
    """What part of a document was not read, and why."""

    #: ``encrypted``, ``unreadable``, ``unsupported``, ``cap`` or ``stopped``.
    reason: str
    #: The bound that was hit, for a ``cap`` gap.
    cap: str | None
    detail: str
    location: str


@dataclass(frozen=True)
class DocumentOutcome:
    """What one decode produced."""

    #: The format read from the content, or ``None`` when it is not a document.
    format: str | None
    records: int
    text_bytes: int
    gaps: tuple[DocumentGap, ...]

    @property
    def complete(self) -> bool:
        """True only when the file is a document and nothing was left unread."""
        return self.format is not None and not self.gaps


@dataclass(frozen=True)
class SelectedRecord:
    """A record a rule selected, with the ids of the selecting rules (sorted)."""

    record: DocumentRecord
    rules: tuple[str, ...]


def _record(raw: Any) -> DocumentRecord:
    text, label, value, kind, location, row_context = raw
    return DocumentRecord(
        text=text,
        label=label,
        value=value,
        kind=kind,
        location=location,
        row_context=tuple((str(h), str(t)) for h, t in row_context),
    )


def _outcome(raw: Any) -> DocumentOutcome:
    fmt, records, text_bytes, gaps = raw
    return DocumentOutcome(
        format=fmt,
        records=int(records),
        text_bytes=int(text_bytes),
        gaps=tuple(DocumentGap(reason, cap, detail, location) for reason, cap, detail, location in gaps),
    )


def _engine() -> Any:
    """The compiled module with document decoding, or the reason it cannot run here."""
    module, missing = _native_module()
    if module is not None and not hasattr(module, "decode_document_bytes"):
        missing = f"the compiled engine {module.__version__} has no document decoders"
        module = None
    if module is None:
        if engine_required():
            raise _missing_engine_defect("document decoding", missing)
        raise SelectorUnavailable(missing)
    return module


def documents_available() -> bool:
    """Whether the compiled document decoders are installed in this runtime."""
    module, _ = _native_module()
    return module is not None and hasattr(module, "decode_document_bytes")


def document_formats() -> tuple[str, ...]:
    """The formats the installed decoders read (empty when they are absent)."""
    module, _ = _native_module()
    return tuple(getattr(module, "DOCUMENT_FORMATS", ()) or ()) if module is not None else ()


def new_cancel_token() -> Any:
    """A stop the decoders check between records (``token.cancel()``)."""
    return _engine().CancelToken()


def sniff_document(data: bytes, name: str = "") -> str | None:
    """The document format of ``data`` from its content, ``None`` when it is not one.

    A file that is recognisably a document but protected or broken also returns its
    best answer through :func:`decode_document`, which declares the gap; here such a
    file returns ``None``.
    """
    try:
        return _engine().sniff_document(data, name)
    except ValueError:
        return None


def _source(path: str | Path | None, data: bytes | None, name: str | None) -> tuple[str | None, bytes | None, str]:
    if (path is None) == (data is None):
        raise ValueError("give exactly one of path or data")
    if path is not None:
        return str(path), None, name or Path(path).name
    return None, data, name or ""


def decode_document(
    *,
    path: str | Path | None = None,
    data: bytes | None = None,
    name: str | None = None,
    max_records: int | None = DEFAULT_MAX_RECORDS,
    max_in_memory_input: int | None = None,
    cancel: Any = None,
) -> tuple[list[DocumentRecord], DocumentOutcome]:
    """Every record of one document, and what was not read.

    Args:
        path: A document on disk (zip formats are streamed from it).
        data: Or the document's bytes.
        name: The file name, used only to break a routing tie.
        max_records: Records returned before the cap gap (``None``: no cap).
        max_in_memory_input: Largest file the whole-file decoders read (default 64 MiB).
        cancel: A token from :func:`new_cancel_token`; a stop is a ``stopped`` gap.
    """
    module = _engine()
    src_path, src_data, src_name = _source(path, data, name)
    kwargs = {"max_records": max_records, "max_in_memory_input": max_in_memory_input, "cancel": cancel}
    if src_path is not None:
        records, outcome = module.decode_document_path(src_path, **kwargs)
    else:
        records, outcome = module.decode_document_bytes(src_data, src_name, **kwargs)
    return [_record(r) for r in records], _outcome(outcome)


def select_document(
    selector: LineSelector,
    *,
    path: str | Path | None = None,
    data: bytes | None = None,
    name: str | None = None,
    max_records: int | None = None,
    max_in_memory_input: int | None = None,
    cancel: Any = None,
) -> tuple[list[SelectedRecord], DocumentOutcome]:
    """The records of one document that ``selector``'s rules select, and what was not read.

    With the compiled selector the decode and the selection run together in the core;
    with the reference selector (development only) every record is decoded by the core
    and selected in Python, with the same answer.
    """
    _engine()  # the decoders must be present whichever selector runs
    src_path, src_data, src_name = _source(path, data, name)
    kwargs = {"max_records": max_records, "max_in_memory_input": max_in_memory_input, "cancel": cancel}
    native = getattr(selector, "_backend", None)
    if selector.info.backend is SelectorBackend.NATIVE and hasattr(native, "select_document_bytes"):
        if src_path is not None:
            kept, outcome = native.select_document_path(src_path, **kwargs)
        else:
            kept, outcome = native.select_document_bytes(src_data, src_name, **kwargs)
        return [SelectedRecord(_record(rec), tuple(rules)) for rec, rules in kept], _outcome(outcome)
    records, outcome = decode_document(
        path=src_path, data=src_data, name=src_name, max_records=max_records,
        max_in_memory_input=max_in_memory_input, cancel=cancel,
    )
    selected = selector.select_many([r.text for r in records])
    return (
        [SelectedRecord(rec, tuple(rules)) for rec, rules in zip(records, selected) if rules],
        outcome,
    )

