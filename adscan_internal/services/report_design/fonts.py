"""Report fonts: static faces shipped with ADscan, never fetched at render time.

Every ADscan document (the deliverable kit, the LITE exposure report, the
progress report, the bonus documents) is drawn in a small set of open-licence
families. They used to come from the Google Fonts service, which meant a PDF
render made an outbound connection and an air-gapped appliance printed in
fallback faces. They now ship inside the package, in ``_fonts/``, and this
module is the single source of truth for them.

Three things live here.

**Which faces a theme declares** (:data:`THEME_FACES`). Each theme declares
exactly the faces its Google request used to, family by family and weight by
weight, so CSS font matching picks the same face for every element it did
before. A weight the CSS asks for that is not declared (``font-weight: 800`` on
Source Serif 4, say) still resolves to the same neighbour it always did.

**How a document references them.** :func:`font_face_css` emits ``@font-face``
rules whose ``src`` is an ``adscan-font:`` reference. That scheme is inert on
purpose: a browser opening an HTML artifact cannot load it and makes no
network request for it, it simply falls back to the next family in the stack.
Two resolvers turn the reference into bytes:

* the shared Chromium engine (``report_engines.chromium_engine``) maps it onto a
  reserved ``.invalid`` origin and answers those requests from this package
  through request interception, while refusing every other external request;
* :func:`embed_report_fonts` inlines the faces as ``data:`` URIs, for an HTML
  artifact that should carry its typography with it.

**Optical sizes.** Fraunces and Source Serif 4 carry an optical-size axis, and
Chrome sets it from each element's font size when the font is variable. A
static face is one instance, so drawing a 52pt headline and a 12pt caption from
the same file changes their proportions, by up to a fifth of the line width at
the extremes (measured). Headless Chrome cannot embed a variable instance in a
PDF either: it rasterises it into a Type 3 font. So the kit carries one static
per (face, optical size) the documents use, and the engine binds each element to
the instance for its own size before printing (:data:`OPTICAL_BINDER_JS`). A
size the kit has no instance for resolves to the nearest one of the same weight
and style.

**Scripts per report language.** Each family has a role (:data:`FAMILY_ROLES`).
A report language whose script the theme faces do not cover names a shipped
script face per role in its registry entry, and :func:`font_face_css` declares
it under every theme family of that role, limited to the script's
``unicode-range``. :func:`uncovered_glyphs` is the guard: every registered
language must render with glyphs a shipped face covers, read from the generated
:mod:`.font_coverage` (``scripts/build_report_font_coverage.py``). English and
Spanish need no script face, so their CSS is the theme's alone.

**Scripts in the data, whatever the report language.** A report in English or
Spanish still prints the client's own names: a group, an OU, an account or a
share path in Chinese, Cyrillic, Arabic... :data:`SCRIPT_FACES` is the registry
of those scripts, keyed by script, each naming the shipped face that draws it
(or recording that none is shipped yet). For every theme family that lacks a
shipped script, a rule declares that face under the family, limited to the code
points the family lacks, in every report language; the theme stacks never
change. Before this the engine image (which has no CJK system font) printed a
box for every Chinese character. CJK faces are TrueType-outline statics on
purpose: Chromium embeds a CFF CJK font (the ``fonts-noto-cjk`` package) as
Type 3, losing the text layer, and that package's fallback draws Japanese glyph
forms. Every Han form ships (Traditional, Simplified, Japanese): the default
CSS prefers Traditional and lets the others fill only what it lacks, and the
shared PDF engine appends the directory's own form when it is another one
(:func:`directory_script_override_css`): the locale set by
:func:`directory_locale_scope` when a caller knows it, otherwise the form the
printed names are written in (:func:`han_locale_for_text`). Right-to-left and
shaped scripts display correctly, but their text layer is weaker than the
glyphs: ``ScriptFace.text_layer`` records what each one copies back as. These
rules are never inlined into an HTML
artifact: a browser draws those scripts with its own system face.

The faces are built by ``scripts/build_report_fonts.py`` (which owns the list of
optical sizes) and listed in ``_fonts/manifest.json``. Every family is under the
SIL Open Font License 1.1; each licence ships beside the faces.

LITE-safe: standard library only, nothing from ``adscan_internal.pro``.
"""

from __future__ import annotations

import base64
import json
import re
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import lru_cache
from importlib.resources import files
from typing import Any, Iterator, Mapping
from urllib.parse import quote, unquote, urlsplit, parse_qs

from adscan_core.reporting.i18n.languages import LANGUAGES, Language
from adscan_core.reporting.i18n.runtime import active_report_language

_DESIGN_PACKAGE = "adscan_internal.services.report_design"
_FONTS_DIR = "_fonts"
MANIFEST_NAME = "manifest.json"

#: The inert reference a stylesheet carries. Not a network scheme in any
#: browser, so an HTML artifact opened anywhere never fetches through it.
FONT_REF_SCHEME = "adscan-font:"

#: The origin the Chromium engine maps references onto. ``.invalid`` is
#: reserved (RFC 2606) and never resolves; the engine answers it from this
#: package before any name resolution would happen, and refuses everything else.
ENGINE_FONT_ORIGIN = "https://fonts.adscan.invalid"


@dataclass(frozen=True)
class FontFace:
    """One declared face: what CSS font matching sees."""

    family: str
    style: str
    weight: int


def _faces(family: str, normal: tuple[int, ...], italic: tuple[int, ...] = ()) -> tuple[FontFace, ...]:
    return tuple(FontFace(family, "normal", w) for w in normal) + tuple(
        FontFace(family, "italic", w) for w in italic
    )


#: The faces each theme declares. Mirrors, face for face, the Google request
#: each theme used to make, so font matching is unchanged, plus two deliberate
#: glyph fallbacks, both already in the kit and listed second in their stack, so
#: they only draw a character the first face lacks:
#:
#: * JetBrains Mono behind Spline Sans Mono, which has no arrows or comparison
#:   signs: a mono label such as "Security Assessment Report" plus an arrow fell
#:   through to the system DejaVu for that glyph.
#: * Inter behind Archivo, which has no check mark, ballot box or warning sign:
#:   "(check) No major non-conformities identified" printed its mark in DejaVu.
THEME_FACES: dict[str, tuple[FontFace, ...]] = {
    "editorial": (
        *_faces("Fraunces", (400, 500, 600, 700, 800, 900), (400, 600)),
        *_faces("Spectral", (400, 500, 600, 700, 800), (400,)),
        *_faces("Archivo", (400, 500, 600, 700, 800, 900)),
        *_faces("Inter", (400, 500, 600, 700, 800, 900)),
        *_faces("Spline Sans Mono", (400, 500, 600, 700)),
        *_faces("JetBrains Mono", (400, 500, 600, 700)),
    ),
    "corporate_light": (
        *_faces("Source Serif 4", (400, 500, 600, 700, 900), (400, 600)),
        *_faces("Inter", (400, 500, 600, 700, 800, 900)),
        *_faces("JetBrains Mono", (400, 500, 600, 700)),
    ),
}

#: The role each shipped family plays in a theme's stacks. A language whose
#: script the theme faces do not cover names one script face per role
#: (:class:`~adscan_core.reporting.i18n.languages.ScriptFonts`), and that face is
#: declared under every theme family of the role, limited to the script's
#: ``unicode-range``, so the theme's stacks need no change.
FAMILY_ROLES: dict[str, str] = {
    "Fraunces": "serif",
    "Spectral": "serif",
    "Source Serif 4": "serif",
    "Archivo": "sans",
    "Inter": "sans",
    "JetBrains Mono": "mono",
    "Spline Sans Mono": "mono",
}

@dataclass(frozen=True)
class ScriptFace:
    """One Unicode script a client directory may write names in, and the shipped face for it.

    Report languages bring their own script faces (:class:`ScriptFonts`); this
    registry is for the OTHER case: a script that reaches an English or Spanish
    report through the client's DATA (a group, an OU, an account, a share). Its
    faces are declared under every theme family that lacks the script, in every
    report language, so no template or stack changes when a script is added.

    Attributes:
        script: Registry key (``han-traditional``, ``cyrillic``, ...).
        unicode_ranges: CSS ``unicode-range`` values the script occupies. The
            rule declared under a theme family covers these MINUS what that
            family already draws, so a shipped face never takes over a glyph a
            theme face draws (the Latin render cannot move).
        sample: A short string in the script, used by the render guard and to
            decide which candidate covers the script.
        shipped: Whether the kit carries a face for it. A script not shipped is
            drawn by whatever the host has (a box on the appliance); the entry
            records the upstream face to ship (``candidate_font``).
        faces: Role (``serif``, ``sans``, ``mono``) to the candidate kit
            families, in preference order. Under a theme family, the theme's own
            families of the same role are tried first (so a theme keeps its own
            look where it covers the script), then these.
        slot: Scripts that share code points (Han in Traditional, Simplified and
            Japanese forms) share a slot; one face per slot is declared, chosen
            by the directory locale (:func:`script_faces_for_locale`).
        locales: BCP 47 tags (and prefixes) that prefer this entry in its slot.
        direction: ``rtl`` for a right-to-left script.
        candidate_font: The upstream OFL family to ship when not shipped.
        text_layer: What copying or searching the script in a PDF returns, as
            measured on 2026-11-18 (Chromium writes each glyph's ToUnicode
            from the face's character map and knows nothing of shaping):

            * ``exact``: every reader tried (poppler, pypdf) returns the
              characters as typed.
            * ``logical-in-poppler``: the name DISPLAYS correctly and poppler
              (pdftotext and the viewers built on it) returns it in logical
              order, but a reader that maps glyph by glyph does not. pypdf
              returns a right-to-left name in reversed word order (Hebrew,
              Arabic), NUL for a glyph only shaping produces (an Arabic
              ligature, a Bengali or Tamil conjunct or reordered vowel sign),
              and the Latin letter iota (U+0269) for Greek iota, whose glyph
              Inter shares with it. Search in such a reader may miss the name.
    """

    script: str
    unicode_ranges: tuple[str, ...]
    sample: str
    shipped: bool
    faces: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    slot: str = ""
    locales: tuple[str, ...] = ()
    direction: str = "ltr"
    candidate_font: str = ""
    text_layer: str = "exact"

    @property
    def slot_key(self) -> str:
        return self.slot or self.script


def _every_role(*families: str) -> dict[str, tuple[str, ...]]:
    return {"serif": families, "sans": families, "mono": families}


#: The kit's own faces that also cover Latin extensions, Greek and Cyrillic, in
#: the order they are tried after a theme's own families of the role.
_KIT_ALPHABETIC = {
    "serif": ("Source Serif 4",),
    "sans": ("Inter",),
    "mono": ("JetBrains Mono",),
}

#: The ranges every CJK form of Han shares: radicals, punctuation, kana,
#: Bopomofo, the ideograph blocks and the full-width forms.
_CJK_RANGES: tuple[str, ...] = (
    "U+2E80-2FDF",  # CJK radicals supplement, Kangxi radicals
    "U+2FF0-2FFF",  # ideographic description characters
    "U+3000-303F",  # CJK symbols and punctuation
    "U+3040-30FF",  # hiragana, katakana
    "U+3100-312F",  # Bopomofo
    "U+3190-31FF",  # kanbun, Bopomofo extended, strokes, katakana extension
    "U+3200-33FF",  # enclosed CJK, CJK compatibility
    "U+3400-4DBF",  # CJK extension A
    "U+4E00-9FFF",  # CJK unified ideographs
    "U+F900-FAFF",  # CJK compatibility ideographs
    "U+FE10-FE1F",  # vertical forms
    "U+FE30-FE4F",  # CJK compatibility forms
    "U+FF00-FF9F",  # full-width forms, half-width katakana
    "U+FFE0-FFEF",  # full-width signs
    "U+20000-2FA1F",  # CJK extensions B and later, compatibility supplement
)

#: Every script ADscan knows a client directory may use, shipped or not. Order
#: matters within a slot: the first SHIPPED entry is the slot's default when the
#: directory locale is unknown. Traditional Chinese leads the Han slot because
#: it is the form the first CJK client reads; a Simplified or Japanese
#: directory gets its own form once that face ships and its locale is known.
SCRIPT_FACES: tuple[ScriptFace, ...] = (
    ScriptFace(
        "latin",
        ("U+0100-024F", "U+1E00-1EFF"),
        "Nguyễn Thị Ảnh Łódź Şükrü",
        shipped=True,
        faces=_KIT_ALPHABETIC,
    ),
    ScriptFace(
        "greek",
        ("U+0370-03FF", "U+1F00-1FFF"),
        "Διαχειριστές τομέα",
        shipped=True,
        faces=_KIT_ALPHABETIC,
        text_layer="logical-in-poppler",
    ),
    ScriptFace(
        "cyrillic",
        ("U+0400-052F", "U+1C80-1C8F", "U+2DE0-2DFF", "U+A640-A69F"),
        "Администраторы домена Ёё Її Єє Ўў",
        shipped=True,
        faces=_KIT_ALPHABETIC,
    ),
    ScriptFace(
        "han-traditional",
        _CJK_RANGES,
        "網域系統管理員 王小明 資訊室 カタカナ ㄅㄆㄇ",
        shipped=True,
        faces=_every_role("Noto Sans TC"),
        slot="han",
        locales=("zh-tw", "zh-hk", "zh-mo", "zh-hant"),
    ),
    ScriptFace(
        "han-simplified",
        _CJK_RANGES,
        "域管理员 王小明 信息室",
        shipped=True,
        faces=_every_role("Noto Sans SC"),
        slot="han",
        locales=("zh", "zh-cn", "zh-sg", "zh-hans"),
    ),
    ScriptFace(
        "japanese",
        _CJK_RANGES,
        "ドメイン管理者 山田太郎",
        shipped=True,
        faces=_every_role("Noto Sans JP"),
        slot="han",
        locales=("ja",),
    ),
    ScriptFace(
        "hangul",
        ("U+1100-11FF", "U+3130-318F", "U+A960-A97F", "U+AC00-D7AF", "U+D7B0-D7FF", "U+FFA0-FFDF"),
        "도메인 관리자 김민수",
        shipped=True,
        faces=_every_role("Noto Sans KR"),
        locales=("ko",),
    ),
    ScriptFace(
        "arabic",
        ("U+0600-06FF", "U+0750-077F", "U+0870-08FF", "U+FB50-FDFF", "U+FE70-FEFF"),
        "مسؤولو المجال",
        shipped=True,
        faces=_every_role("Noto Sans Arabic"),
        direction="rtl",
        text_layer="logical-in-poppler",
    ),
    ScriptFace(
        "hebrew",
        ("U+0590-05FF", "U+FB1D-FB4F"),
        "מנהלי תחום",
        shipped=True,
        faces=_every_role("Noto Sans Hebrew"),
        direction="rtl",
        text_layer="logical-in-poppler",
    ),
    ScriptFace(
        "devanagari",
        ("U+0900-097F", "U+A8E0-A8FF"),
        "डोमेन व्यवस्थापक",
        shipped=True,
        faces=_every_role("Noto Sans Devanagari"),
    ),
    ScriptFace(
        "bengali",
        ("U+0980-09FF",),
        "ডোমেইন প্রশাসক",
        shipped=True,
        faces=_every_role("Noto Sans Bengali"),
        text_layer="logical-in-poppler",
    ),
    ScriptFace(
        "tamil",
        ("U+0B80-0BFF",),
        "டொமைன் நிர்வாகிகள்",
        shipped=True,
        faces=_every_role("Noto Sans Tamil"),
        text_layer="logical-in-poppler",
    ),
    ScriptFace("thai", ("U+0E00-0E7F",), "ผู้ดูแลระบบโดเมน", shipped=True, faces=_every_role("Noto Sans Thai")))

#: Kit families that exist only to draw scripts in client data, with the weights
#: shipped. The build subsets each to the ranges of the registry scripts naming
#: it. They are never inlined into an HTML artifact (see
#: :func:`embed_report_fonts`).
SCRIPT_KIT_FAMILIES: dict[str, tuple[int, ...]] = {
    "Noto Sans TC": (400, 700),
    "Noto Sans SC": (400, 700),
    "Noto Sans JP": (400, 700),
    "Noto Sans KR": (400, 700),
    "Noto Sans Arabic": (400, 700),
    "Noto Sans Hebrew": (400, 700),
    "Noto Sans Devanagari": (400, 700),
    "Noto Sans Bengali": (400, 700),
    "Noto Sans Tamil": (400, 700),
    "Noto Sans Thai": (400, 700),
}

#: Marks a data-script rule inside its declaration block, so the HTML artifact
#: can leave it out. A CSS comment, inert to every engine.
_DATA_RULE_MARK = "/*adscan-data-script*/"


def script_face(script: str) -> ScriptFace | None:
    """The registry entry for ``script``, or ``None`` when it is not registered."""
    return next((entry for entry in SCRIPT_FACES if entry.script == script), None)


def _locale_tag(locale: str | None) -> str:
    return (locale or "").strip().lower().replace("_", "-")


def _locale_match(entry: ScriptFace, tag: str) -> int:
    """Length of the longest of ``entry``'s locales that ``tag`` is or starts with (0: none)."""
    if not tag:
        return 0
    return max((len(loc) for loc in entry.locales if tag == loc or tag.startswith(loc + "-")), default=0)


def script_faces_for_locale(locale: str | None = None) -> tuple[ScriptFace, ...]:
    """The shipped script faces a report declares, one per slot, for a directory locale.

    The lookup a directory-locale registry can use. In a slot with alternatives
    (Han), the shipped entry whose locales best match ``locale`` wins; with no
    match, an unknown locale, or the preferred form not shipped, the slot's
    first shipped entry does. A script whose face is not shipped is absent.

    Args:
        locale: The directory's locale as a BCP 47 tag (``zh-TW``, ``zh-Hans-CN``,
            ``ja-JP``), or ``None`` when unknown.
    """
    tag = _locale_tag(locale)
    chosen: dict[str, ScriptFace] = {}
    for entry in SCRIPT_FACES:
        if not entry.shipped:
            continue
        current = chosen.get(entry.slot_key)
        if current is None or _locale_match(entry, tag) > _locale_match(current, tag):
            chosen[entry.slot_key] = entry
    return tuple(chosen.values())


def script_chain_for_locale(locale: str | None = None) -> tuple[ScriptFace, ...]:
    """Every shipped script face, in DECLARATION order for a directory locale.

    Within a slot the locale's preferred form is declared LAST, because a later
    ``@font-face`` rule is tried first for a character in its range; the other
    forms come before it, so they fill only the characters the preferred face
    lacks (a Traditional Chinese face has no Simplified-only ideograph such as
    员). Unknown locale: Traditional Chinese, then Simplified, then Japanese.
    """
    preferred = {entry.slot_key: entry for entry in script_faces_for_locale(locale)}
    by_slot: dict[str, list[ScriptFace]] = {}
    for entry in SCRIPT_FACES:
        if entry.shipped:
            by_slot.setdefault(entry.slot_key, []).append(entry)
    chain: list[ScriptFace] = []
    for slot, entries in by_slot.items():
        others = [entry for entry in entries if entry is not preferred[slot]]
        chain.extend(reversed(others))
        chain.append(preferred[slot])
    return tuple(chain)


_DIRECTORY_LOCALE: ContextVar[str | None] = ContextVar("adscan_report_directory_locale", default=None)


@contextmanager
def directory_locale_scope(locale: str | None) -> Iterator[None]:
    """Render inside this block for a directory whose locale is known (``zh-CN``, ``ja``).

    Picks the Han form of every PDF rendered inside it; outside, the form is
    read from the names the document prints (:func:`han_locale_for_text`).
    """
    token = _DIRECTORY_LOCALE.set(locale)
    try:
        yield
    finally:
        _DIRECTORY_LOCALE.reset(token)


def active_directory_locale() -> str | None:
    """The directory locale set by :func:`directory_locale_scope`, if any."""
    return _DIRECTORY_LOCALE.get()


_KANA_RE = re.compile("[\u3040-\u309f\u30a0-\u30ff]")
_HAN_RE = re.compile("[\u3400-\u4dbf\u4e00-\u9fff\U00020000-\U0002fa1f]")

#: Kana in fewer places than this (or than a tenth of the ideographs) is a
#: borrowed name in a Chinese directory, not a Japanese one.
_MIN_KANA = 2


@lru_cache(maxsize=1)
def _han_form_markers() -> tuple[frozenset[int], frozenset[int]]:
    """(Simplified-only, Traditional-only) ideographs, read from the shipped faces' coverage."""
    def codepoints(family: str) -> set[int]:
        return {cp for low, high in (_covered(family) or ()) for cp in range(low, high + 1) if cp >= 0x3400}

    traditional, simplified = codepoints("Noto Sans TC"), codepoints("Noto Sans SC")
    if not traditional or not simplified:
        return frozenset(), frozenset()
    return frozenset(simplified - traditional), frozenset(traditional - simplified)


def han_locale_for_text(text: str) -> str | None:
    """The Han form a set of names is written in: ``ja``, ``zh-Hans``, ``zh-Hant`` or ``None``.

    The proxy for the directory locale when nothing recorded it: the names a
    report prints ARE the directory's names. Kana means Japanese. Otherwise the
    ideographs only one form has decide: one the Traditional face lacks marks
    Simplified text, one the Simplified face lacks marks Traditional text.
    ``None`` when the text says nothing (no Han, or only shared ideographs).
    """
    han = _HAN_RE.findall(text)
    kana = len(_KANA_RE.findall(text))
    if kana >= max(_MIN_KANA, len(han) // 10):
        return "ja"
    if not han:
        return None
    simplified_only, traditional_only = _han_form_markers()
    codepoints = [ord(ch) for ch in han]
    simplified = sum(1 for cp in codepoints if cp in simplified_only)
    traditional = sum(1 for cp in codepoints if cp in traditional_only)
    if simplified > traditional:
        return "zh-Hans"
    if traditional > simplified:
        return "zh-Hant"
    return None


#: The Han form a report LANGUAGE is written in. A document in such a language
#: draws its Han characters in that form whatever the directory's names are: the
#: other shipped forms stay in the chain and fill only the characters the
#: preferred face lacks, so a Simplified name in a Traditional report still
#: renders. Only an explicit :func:`directory_locale_scope` overrides it.
_LANGUAGE_HAN_LOCALE: dict[str, str] = {"zh-TW": "zh-Hant"}

_NON_PROSE_RE = re.compile(r"<(style|script|pre|code|svg)\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")


def _report_language_han_locale() -> str | None:
    return _LANGUAGE_HAN_LOCALE.get(active_report_language())


def visible_text(html: str) -> str:
    """The prose of ``html``: no styles, scripts, code samples, SVG or tag attributes.

    A command sample or a stylesheet names several Han forms at once (a
    password-search pattern lists both), so it says nothing about the form the
    directory writes in; only the text a reader sees does.
    """
    return _TAG_RE.sub(" ", _NON_PROSE_RE.sub(" ", html))


def directory_script_override_css(html: str) -> str:
    """Rules that switch a rendered document to its directory's Han form, or ``""``.

    The shared PDF engine appends these to every document, so both tiers and
    every theme follow the directory without each caller threading a locale.
    Empty when the form is the default one (the document is then unchanged).
    The rules are declared after the document's own, so they win for the
    characters in their ranges.
    """
    locale = active_directory_locale() or _report_language_han_locale() or han_locale_for_text(visible_text(html))
    if locale is None:
        return ""
    default = {entry.slot_key: entry for entry in script_faces_for_locale(None)}
    chosen = {entry.slot_key: entry for entry in script_faces_for_locale(locale)}
    if chosen == default:
        return ""
    rules = list(dict.fromkeys(rule for theme in THEME_FACES for rule in _data_face_rules(theme, locale)))
    return "\n".join(rules)


def preferred_script(slot_or_script: str, locale: str | None) -> ScriptFace | None:
    """The entry a directory locale would WANT for a slot, shipped or not.

    Lets a caller say "this Japanese directory needs Noto Sans JP, which is not
    shipped" rather than silently drawing Japanese names in Traditional forms.
    """
    tag = _locale_tag(locale)
    entries = [e for e in SCRIPT_FACES if slot_or_script in (e.slot_key, e.script)]
    if not entries:
        return None
    return max(entries, key=lambda entry: (_locale_match(entry, tag), entry.shipped))


def font_for_script(script: str, role: str = "sans") -> str | None:
    """The shipped kit family that draws ``script`` for ``role``, or ``None`` when not shipped."""
    entry = script_face(script)
    if entry is None or not entry.shipped:
        return None
    families = entry.faces.get(role) or ()
    return families[0] if families else None



#: Families with an optical-size axis, and the axis range. Chrome sets the axis
#: to the element's font size in CSS pixels, clamped to this range.
OPTICAL_SIZE_AXES: dict[str, tuple[float, float]] = {
    "Fraunces": (9.0, 144.0),
    "Source Serif 4": (8.0, 60.0),
}

#: The optical size an optical family is drawn at where nothing binds it per
#: element: an HTML artifact opened in a browser, and the first layout pass in
#: the engine. A heading size, because both families are display faces here.
BASE_OPTICAL_SIZE: dict[str, float] = {
    "Fraunces": 21.333,
    "Source Serif 4": 21.333,
}


@dataclass(frozen=True)
class KitFile:
    """One file of the kit, as listed in the manifest."""

    family: str
    style: str
    weight: int
    opsz: float | None
    file: str


def _fonts_root() -> Any:
    return files(_DESIGN_PACKAGE).joinpath(_FONTS_DIR)


@lru_cache(maxsize=1)
def load_manifest() -> tuple[KitFile, ...]:
    """Return every file the kit ships. Empty when the kit is not installed."""
    try:
        raw = json.loads(_fonts_root().joinpath(MANIFEST_NAME).read_text(encoding="utf-8"))
    except (FileNotFoundError, ModuleNotFoundError, OSError, ValueError):
        return ()
    entries: list[KitFile] = []
    for item in raw.get("faces", []):
        opsz = item.get("opsz")
        entries.append(
            KitFile(
                family=str(item["family"]),
                style=str(item["style"]),
                weight=int(item["weight"]),
                opsz=float(opsz) if opsz is not None else None,
                file=str(item["file"]),
            )
        )
    return tuple(entries)


@lru_cache(maxsize=None)
def _read_font_file(filename: str) -> bytes | None:
    try:
        return _fonts_root().joinpath(filename).read_bytes()
    except (FileNotFoundError, ModuleNotFoundError, OSError):
        return None


def clamp_optical_size(family: str, size_px: float) -> float:
    """The optical size Chrome would use for ``family`` at ``size_px``."""
    low, high = OPTICAL_SIZE_AXES[family]
    return round(min(high, max(low, size_px)), 3)


def resolve_face_file(
    family: str, style: str, weight: int, opsz: float | None = None
) -> tuple[KitFile, bool] | None:
    """Pick the kit file for one face, and say whether it is an exact match.

    For an optical family the file nearest to ``opsz`` (or to the family's base
    optical size) is chosen among the files of the SAME style and weight, so a
    missing size never changes the weight or the slant, only the optical size.

    Returns:
        ``(file, exact)`` or ``None`` when the kit has no file for that face.
    """
    candidates = [
        kit
        for kit in load_manifest()
        if kit.family == family and kit.style == style and kit.weight == weight
    ]
    if not candidates:
        return None
    if family not in OPTICAL_SIZE_AXES:
        return candidates[0], True
    target = clamp_optical_size(family, opsz if opsz is not None else BASE_OPTICAL_SIZE[family])
    best = min(candidates, key=lambda kit: (abs((kit.opsz or 0.0) - target), kit.opsz or 0.0))
    return best, opsz is not None and abs((best.opsz or 0.0) - target) < 0.0015


def _face_ref(face: FontFace) -> str:
    return f"{quote(face.family)}/{face.style}/{face.weight}"


def _nearest_script_face(family: str, style: str, weight: int) -> FontFace | None:
    """The shipped face of a script family closest to a theme face's weight."""
    shipped = [kit for kit in load_manifest() if kit.family == family]
    candidates = [kit for kit in shipped if kit.style == style] or [kit for kit in shipped if kit.style == "normal"]
    if not candidates:
        return None
    best = min(candidates, key=lambda kit: (abs(kit.weight - weight), kit.weight))
    return FontFace(best.family, best.style, best.weight)


def _aliased_rule(face: FontFace, shipped: FontFace, unicode_range: str, *, mark: str = "") -> str:
    """Declare ``shipped`` under ``face``'s family, style and weight, for ``unicode_range`` only."""
    return (
        "@font-face{"
        f"{mark}font-family:'{face.family}';font-style:{face.style};"
        f"font-weight:{face.weight};font-display:block;unicode-range:{unicode_range};"
        f'src:url("{FONT_REF_SCHEME}{_face_ref(shipped)}") format("woff2")'
        "}"
    )


def _range_strings(ranges: tuple[tuple[int, int], ...]) -> str:
    return ",".join(f"U+{low:X}" if low == high else f"U+{low:X}-{high:X}" for low, high in ranges)


@lru_cache(maxsize=None)
def _script_gap(script: str, family: str) -> tuple[tuple[int, int], ...]:
    """The code points of ``script`` that ``family`` does not draw, as ranges."""
    entry = script_face(script)
    if entry is None:
        return ()
    covered = _covered(family) or ()
    gaps: list[tuple[int, int]] = []
    for low, high in _css_unicode_ranges(entry.unicode_ranges):
        start = low
        for c_low, c_high in covered:
            if c_high < start or c_low > high:
                continue
            if c_low > start:
                gaps.append((start, c_low - 1))
            start = max(start, c_high + 1)
            if start > high:
                break
        if start <= high:
            gaps.append((start, high))
    return tuple(gaps)


@lru_cache(maxsize=None)
def _script_alias_family(theme: str, family: str, script: str) -> str | None:
    """The kit family that draws ``script`` under ``family`` in ``theme``.

    The theme's own families of the same role first, so a theme keeps its look
    where it covers the script (editorial's Spectral for Cyrillic under
    Fraunces), then the registry's candidates. The first family that draws
    every character of the script's sample within its ranges wins.
    """
    entry = script_face(script)
    if entry is None or not entry.shipped:
        return None
    role = FAMILY_ROLES.get(family, "")
    own = [f for f in dict.fromkeys(face.family for face in THEME_FACES.get(theme, ())) if f != family]
    candidates = [f for f in own if FAMILY_ROLES.get(f) == role] + [
        f for f in entry.faces.get(role, ()) if f != family
    ]
    ranges = _css_unicode_ranges(entry.unicode_ranges)
    needed = [ord(ch) for ch in entry.sample if _in_ranges(ord(ch), ranges)]
    shipped_families = {kit.family for kit in load_manifest()}
    for candidate in dict.fromkeys(candidates):
        covered = _covered(candidate) or ()
        if candidate in shipped_families and all(_in_ranges(cp, covered) for cp in needed):
            return candidate
    return None


def _data_face_rules(theme: str, locale: str | None = None) -> list[str]:
    """Rules that draw client-data scripts under every theme family that lacks them.

    One rule per (theme face, shipped script) whose script the face does not
    fully draw, limited to the code points it lacks, so no glyph a theme face
    draws changes. Language-independent: the scripts come from the directory.
    """
    rules: list[str] = []
    entries = script_chain_for_locale(locale)
    for face in THEME_FACES.get(theme, ()):
        for entry in entries:
            gap = _script_gap(entry.script, face.family)
            alias = _script_alias_family(theme, face.family, entry.script) if gap else None
            shipped = _nearest_script_face(alias, face.style, face.weight) if alias else None
            if shipped is not None:
                rules.append(_aliased_rule(face, shipped, _range_strings(gap), mark=_DATA_RULE_MARK))
    return rules


def _script_face_rules(theme: str, language: Language) -> list[str]:
    """Rules that draw ``language``'s script under each theme family of a role."""
    fonts = language.fonts
    if not fonts.script_faces:
        return []
    unicode_range = ",".join(fonts.unicode_ranges)
    rules: list[str] = []
    for face in THEME_FACES.get(theme, ()):
        script_family = fonts.script_faces.get(FAMILY_ROLES.get(face.family, ""))
        script_face = _nearest_script_face(script_family, face.style, face.weight) if script_family else None
        if script_face is None:
            continue
        rules.append(_aliased_rule(face, script_face, unicode_range))
    return rules


def font_face_css(theme: str, language: Language | None = None, *, directory_locale: str | None = None) -> str:
    """Return the ``@font-face`` rules for ``theme``'s faces.

    The ``src`` of each rule is an inert ``adscan-font:`` reference; see the
    module docstring for who resolves it. Unknown themes get no rules.

    Args:
        theme: A theme of :data:`THEME_FACES`.
        language: The report language (default: the active one). A language
            whose script needs its own faces adds them under the theme
            families; English and Spanish add nothing beyond the data faces.
        directory_locale: The client directory's locale, when known: picks the
            Han form (Traditional, Simplified, Japanese) among the shipped ones.

    Order matters: the theme faces, then the data faces
    (:data:`SCRIPT_FACES`, every language), then the language's script
    faces. Within a family, a later rule whose ``unicode-range`` holds a
    character is tried first, so a language's own face for a script wins over
    the data face for the same script.
    """
    if language is None:
        language = LANGUAGES[active_report_language()]
    rules = [
        "@font-face{"
        f"font-family:'{face.family}';font-style:{face.style};"
        f"font-weight:{face.weight};font-display:block;"
        f'src:url("{FONT_REF_SCHEME}{_face_ref(face)}") format("woff2")'
        "}"
        for face in THEME_FACES.get(theme, ())
    ]
    if rules:
        rules.extend(_data_face_rules(theme, directory_locale))
        rules.extend(_script_face_rules(theme, language))
        if language.fonts.upright_untracked:
            # Language data, not a template rule: every document of the language gets it.
            rules.append(f":lang({language.code}){{font-style:normal !important;letter-spacing:0 !important}}")
    if not rules:
        return ""
    header = (
        "/* ADscan report faces, shipped with the product and never fetched.\n"
        "   Their adscan-font references are resolved by the report engine, or inlined\n"
        "   by embed_report_fonts(); a browser on its own ignores them. */"
    )
    return header + "\n" + "\n".join(rules)


def _covered(family: str) -> tuple[tuple[int, int], ...] | None:
    from adscan_internal.services.report_design.font_coverage import FAMILY_COVERAGE  # noqa: PLC0415

    return FAMILY_COVERAGE.get(family)


def _in_ranges(codepoint: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(low <= codepoint <= high for low, high in ranges)


@lru_cache(maxsize=None)
def _css_unicode_ranges(values: tuple[str, ...]) -> tuple[tuple[int, int], ...]:
    out: list[tuple[int, int]] = []
    for value in values:
        low, _, high = value.strip().upper().removeprefix("U+").partition("-")
        out.append((int(low, 16), int(high or low, 16)))
    return tuple(out)


def _data_face_draws(theme: str, family: str, codepoint: int) -> bool:
    """Whether a shipped data-script rule under ``family`` draws ``codepoint``."""
    for entry in script_chain_for_locale(None):
        if not _in_ranges(codepoint, _script_gap(entry.script, family)):
            continue
        alias = _script_alias_family(theme, family, entry.script)
        if alias and _in_ranges(codepoint, _covered(alias) or ()):
            return True
    return False


def uncovered_glyphs(language: Language, theme: str, *, text: str = "") -> dict[str, str]:
    """Characters of ``language`` that no shipped face would draw, per theme family.

    A character is covered when the theme family draws it, when a data-script
    rule declared under that family (:data:`SCRIPT_FACES`) draws it, or when the language's script face for that
    family's role is shipped, draws it, and the character lies in the
    script's ``unicode-range``. The characters
    checked are printable ASCII, the language's exemplars and every character
    of ``text`` (the guard passes the language's translated tables, so a
    character outside the exemplars, or outside a subset kit, is caught too).
    Empty means every theme family renders the language with shipped glyphs.
    """
    extra = (ch for ch in text if ch.isprintable() and not ch.isspace())
    needed = list(
        dict.fromkeys([chr(cp) for cp in range(0x20, 0x7F)] + list(language.fonts.exemplar_characters) + list(extra))
    )
    script_ranges = _css_unicode_ranges(language.fonts.unicode_ranges)
    gaps: dict[str, str] = {}
    for family in dict.fromkeys(face.family for face in THEME_FACES.get(theme, ())):
        own = _covered(family) or ()
        script_family = language.fonts.script_faces.get(FAMILY_ROLES.get(family, ""))
        script = (_covered(script_family) or ()) if script_family else ()
        missing = [
            ch
            for ch in needed
            if not _in_ranges(ord(ch), own)
            and not _data_face_draws(theme, family, ord(ch))
            and not (_in_ranges(ord(ch), script) and _in_ranges(ord(ch), script_ranges))
        ]
        if missing:
            gaps[family] = "".join(missing)
    return gaps


def glyphs_no_shipped_face_draws(theme: str, text: str) -> str:
    """Characters of ``text`` that NO face of ``theme`` can draw, so a system font would.

    The companion to :func:`uncovered_glyphs`, and deliberately a weaker
    question, because the two answer different ones and confusing them costs
    real work.

    :func:`uncovered_glyphs` asks it family by family: can EVERY family of the
    theme draw this? That is the right question for a SCRIPT, where a language's
    text is the bulk of the document and a per-glyph fallback into another
    family mid-word would show. It is the wrong question for an isolated SYMBOL,
    because falling back for one character is precisely what the theme's stacks
    are built to do, and :data:`THEME_FACES` says so: JetBrains Mono sits behind
    Spline Sans Mono exactly because Spline Sans Mono has no arrows or
    comparison signs, and Inter sits behind Archivo for the check mark.

    Measured in the Playbook with the engine's font routing live (so the shipped
    faces actually load) and Chromium asked which face drew each glyph: a delta
    in the mono cover key is drawn by JetBrains Mono, in the display figure by
    Spectral, in a sans roadmap line by Archivo, and an arrow in a route label
    by JetBrains Mono. Every one is a shipped face, while
    :func:`uncovered_glyphs` reports all of them as gaps of Fraunces and Spline
    Sans Mono. So this is the predicate that tells you a system font will be
    used, and it is the one to apply to a corpus of client prose.

    Args:
        theme: A theme of :data:`THEME_FACES`.
        text: The characters to check.

    Returns:
        The offending characters, in the order they first appear. Empty when
        every character has a shipped face behind it.
    """
    families = dict.fromkeys(face.family for face in THEME_FACES.get(theme, ()))
    if not families:
        return ""
    ranges = [r for family in families for r in (_covered(family) or ())]
    missing: list[str] = []
    for ch in dict.fromkeys(text):
        if not ch.isprintable() or ch.isspace():
            continue
        if not _in_ranges(ord(ch), tuple(ranges)) and not any(
            _data_face_draws(theme, family, ord(ch)) for family in families
        ):
            missing.append(ch)
    return "".join(missing)


_REF_RE = re.compile(re.escape(FONT_REF_SCHEME) + r"([^\"')\s]+)")

#: One data-script rule (:func:`_data_face_rules`), which the HTML never inlines.
_DATA_RULE_RE = re.compile(r"@font-face\{" + re.escape(_DATA_RULE_MARK) + r"[^{}]*\}\n?")


def _parse_ref(ref: str) -> tuple[str, str, int, float | None] | None:
    """``Family/style/weight[?opsz=N]`` → its parts, or ``None`` if malformed."""
    path, _, query = ref.partition("?")
    parts = path.strip("/").split("/")
    if len(parts) != 3:
        return None
    family, style, weight = unquote(parts[0]), parts[1], parts[2]
    if style not in ("normal", "italic") or not weight.isdigit():
        return None
    opsz: float | None = None
    values = parse_qs(query).get("opsz")
    if values:
        try:
            opsz = float(values[0])
        except ValueError:
            opsz = None
    return family, style, int(weight), opsz


@lru_cache(maxsize=None)
def _data_uri_for_ref(ref: str) -> str | None:
    parsed = _parse_ref(ref)
    if parsed is None:
        return None
    resolved = resolve_face_file(*parsed)
    if resolved is None:
        return None
    body = _read_font_file(resolved[0].file)
    if body is None:
        return None
    return "data:font/woff2;base64," + base64.b64encode(body).decode("ascii")


def embed_report_fonts(html: str) -> str:
    """Inline every ``adscan-font:`` reference in ``html`` as a ``data:`` URI.

    For an HTML artifact written to disk that should carry its own typography.
    A reference the kit cannot resolve is left as it is, which a browser
    ignores, so the result never depends on the network either way. The
    data-script rules (:data:`SCRIPT_FACES`) are removed rather than inlined:
    each is declared once per theme face and would repeat its file each time
    (megabytes for CJK), and a browser draws those scripts with its own system
    face, which every desktop that reads them has.
    """
    html = _DATA_RULE_RE.sub("", html)

    def _swap(match: re.Match[str]) -> str:
        return _data_uri_for_ref(match.group(1)) or match.group(0)

    return _REF_RE.sub(_swap, html)


def route_font_refs_to_engine(html: str) -> str:
    """Point ``adscan-font:`` references at the engine's reserved origin."""
    return html.replace(FONT_REF_SCHEME, ENGINE_FONT_ORIGIN + "/")


@dataclass(frozen=True)
class EngineFontResponse:
    """What the engine answers for one font request."""

    body: bytes
    kit_file: str
    exact: bool


def resolve_engine_font_request(url: str) -> EngineFontResponse | None:
    """Answer a request on :data:`ENGINE_FONT_ORIGIN`, or ``None`` if unknown."""
    if not url.startswith(ENGINE_FONT_ORIGIN + "/"):
        return None
    split = urlsplit(url)
    ref = split.path.lstrip("/") + (f"?{split.query}" if split.query else "")
    parsed = _parse_ref(ref)
    if parsed is None:
        return None
    resolved = resolve_face_file(*parsed)
    if resolved is None:
        return None
    kit, exact = resolved
    body = _read_font_file(kit.file)
    if body is None:
        return None
    # A request without an optical size is a base face: exact by definition.
    return EngineFontResponse(body=body, kit_file=kit.file, exact=exact or parsed[3] is None)


#: Binds every element drawn in an optical family to the instance for its own
#: size, the way Chrome's automatic optical sizing would with a variable font.
#:
#: For each such element (and each styled pseudo-element) it computes the
#: optical size from the computed font size, and prepends a family named for
#: that size to the element's own stack. Each sized family re-declares exactly
#: the faces the document declared for the base family, with the same
#: descriptors, so font matching still picks the same weight and slant; only
#: the file behind the face changes. Everything is measured before anything is
#: changed, so a parent's new family cannot leak into a child's measurement.
#:
#: Returns the font loads to wait for, as CSS ``font`` shorthands.
OPTICAL_BINDER_JS = r"""
({axes, origin}) => {
  const strip = (s) => s.trim().replace(/^["']|["']$/g, '');
  const firstFamily = (stack) => strip(stack.split(',')[0] || '');
  const quoteFamily = (s) => '"' + s.replace(/["\\]/g, '\\$&') + '"';
  const declared = new Map();
  for (const face of document.fonts) {
    const family = strip(face.family);
    if (!(family in axes)) continue;
    // A face limited to a script range (the CJK data faces, a report language's
    // script face) is served from another family's file: the sized copy would
    // ask for that range from the optical family's own file, which lacks it.
    // Leave it out, so those characters fall through to the base family.
    if ((face.unicodeRange || 'U+0-10FFFF').toUpperCase() !== 'U+0-10FFFF') continue;
    if (!declared.has(family)) declared.set(family, []);
    declared.get(family).push(face);
  }
  const sized = (family, px) => {
    const [low, high] = axes[family];
    const opsz = Math.round(Math.min(high, Math.max(low, px)) * 1000) / 1000;
    return {name: `${family} opsz ${opsz}`, family, opsz};
  };
  const PSEUDOS = ['::before', '::after', '::marker', '::first-letter', '::first-line'];
  const plan = [];
  const pseudoPlan = [];
  const elements = document.querySelectorAll('*');
  for (const el of elements) {
    const cs = getComputedStyle(el);
    const family = firstFamily(cs.fontFamily);
    let hostName = null;
    if (declared.has(family)) {
      const target = sized(family, parseFloat(cs.fontSize));
      hostName = target.name;
      plan.push([el, target, cs.fontFamily, cs.fontStyle, cs.fontWeight]);
    }
    for (const pseudo of PSEUDOS) {
      const ps = getComputedStyle(el, pseudo);
      if ((pseudo === '::before' || pseudo === '::after') &&
          (ps.content === 'none' || ps.content === 'normal')) continue;
      if (pseudo === '::marker' && cs.display !== 'list-item') continue;
      const pFamily = firstFamily(ps.fontFamily);
      if (!declared.has(pFamily)) continue;
      const target = sized(pFamily, parseFloat(ps.fontSize));
      // ::first-letter / ::first-line compute to the host's values when no rule
      // styles them; binding those would only repeat the host's binding.
      if ((pseudo === '::first-letter' || pseudo === '::first-line') &&
          target.name === hostName && ps.fontFamily === cs.fontFamily) continue;
      pseudoPlan.push([el, pseudo, target, ps.fontFamily, ps.fontStyle, ps.fontWeight]);
    }
  }
  const needed = new Map();
  const loads = new Set();
  for (const [el, target, stack, style, weight] of plan) {
    el.style.setProperty('font-family', `${quoteFamily(target.name)}, ${stack}`, 'important');
    needed.set(target.name, target);
    loads.add(`${style} ${weight} 16px ${quoteFamily(target.name)}`);
  }
  const pseudoRules = [];
  pseudoPlan.forEach(([el, pseudo, target, stack, style, weight], index) => {
    el.setAttribute('data-adscan-opsz-' + index, '');
    pseudoRules.push(`[data-adscan-opsz-${index}]${pseudo}{font-family:${quoteFamily(target.name)}, ${stack} !important}`);
    needed.set(target.name, target);
    loads.add(`${style} ${weight} 16px ${quoteFamily(target.name)}`);
  });
  const faceRules = [];
  for (const target of needed.values()) {
    for (const face of declared.get(target.family)) {
      const src = `${origin}/${encodeURIComponent(target.family)}/${face.style}/${face.weight}?opsz=${target.opsz}`;
      faceRules.push(
        `@font-face{font-family:${quoteFamily(target.name)};font-style:${face.style};` +
        `font-weight:${face.weight};font-stretch:${face.stretch};unicode-range:${face.unicodeRange};` +
        `font-display:block;src:url("${src}") format("woff2")}`);
    }
  }
  if (faceRules.length || pseudoRules.length) {
    const style = document.createElement('style');
    style.id = 'adscan-optical-sizes';
    style.textContent = faceRules.concat(pseudoRules).join('\n');
    document.head.appendChild(style);
  }
  return {elements: plan.length, pseudos: pseudoPlan.length, families: needed.size, loads: [...loads]};
}
"""

#: Waits until every face a bound element needs has loaded. Font loads start
#: only when text needs them, so this asks for each one explicitly through the
#: same matching the layout uses, then returns the faces that failed.
OPTICAL_LOADS_JS = r"""
async (loads) => {
  document.body && document.body.getBoundingClientRect();
  await Promise.all(loads.map((spec) => document.fonts.load(spec).catch(() => [])));
  await document.fonts.ready;
  return [...document.fonts].filter((f) => f.status === 'error')
    .map((f) => `${f.family} ${f.style} ${f.weight}`);
}
"""


__all__ = [
    "BASE_OPTICAL_SIZE",
    "SCRIPT_FACES",
    "SCRIPT_KIT_FAMILIES",
    "ScriptFace",
    "ENGINE_FONT_ORIGIN",
    "EngineFontResponse",
    "FONT_REF_SCHEME",
    "FontFace",
    "KitFile",
    "MANIFEST_NAME",
    "OPTICAL_BINDER_JS",
    "OPTICAL_LOADS_JS",
    "OPTICAL_SIZE_AXES",
    "THEME_FACES",
    "clamp_optical_size",
    "embed_report_fonts",
    "font_face_css",
    "font_for_script",
    "glyphs_no_shipped_face_draws",
    "load_manifest",
    "resolve_engine_font_request",
    "resolve_face_file",
    "active_directory_locale",
    "directory_locale_scope",
    "directory_script_override_css",
    "han_locale_for_text",
    "preferred_script",
    "script_chain_for_locale",
    "route_font_refs_to_engine",
    "script_face",
    "script_faces_for_locale",
]
