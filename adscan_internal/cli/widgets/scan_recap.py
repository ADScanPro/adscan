"""Premium end-of-scan recap widget (LITE-safe, pure render).

The recap is the highest-value screen in the LITE experience: it renders what
the scan actually proved (the headline validated attack path, the severity
picture, the top findings) in the same editorial-forensic house style as the
interactive ``attack_paths`` view. It is a DIGEST, not the explorer — one
headline path, severity counts, and a pointer to the ``attack_paths`` REPL command.

Design: a pure data model (:class:`ScanRecapModel`) plus a pure renderer
(:func:`build_recap_body`) that is a total function of the model. All AD I/O
lives in the orchestration seam (``post_scan_suggestions.build_scan_recap_model``)
so the three outcome states are unit-testable without a shell or a DC.

Aesthetic direction is inherited from
``adscan_internal/cli/compromise_render.py``: hairline separators, restrained
color, one crimson reserved for the ``★ DOMAIN COMPROMISED`` terminus. Colors
come from the theme SSOT ``adscan_core.theme`` — no hardcoded hex.

The widget never constructs a raw ``rich.Console`` (TeeConsole invariant) and
never parses uncontrolled strings as markup: every interpolated value is wrapped
in a ``Text`` object (literal, MarkupError-safe). Node/domain labels are
``mark_sensitive``-wrapped so they render cleartext to the operator but are
scrubbed in telemetry.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text

from adscan_core.reporting.technical_report import FindingsSummary
from adscan_core.theme import (
    ADSCAN_PRIMARY_BRIGHT,
    COLOR_AMBER,
    COLOR_CRIMSON,
    COLOR_STEEL,
)
from adscan_internal.rich_output import mark_sensitive
from adscan_internal.services.attack_fanout_rollup import FanoutStep
from adscan_internal.services.compromise_class import (
    CompromiseClass,
    compromise_reach_label_short,
)
from adscan_internal.services.edge_kind import EdgeKind

# ``incomplete``: the core of an authenticated assessment (collection and
# attack-path discovery) never completed for the subject domain, so the run has
# no evidence that the domain held and must not say so.
Outcome = Literal["domain_compromised", "findings", "clean", "incomplete"]

# Width of the hairline separators. Keeps the recap visually aligned with the
# ~78-col premium panels without hardcoding the terminal width (the panel clips).
_HAIRLINE_WIDTH: int = 72

# Severity ramp — only the count/dot carries the color, the word stays dim.
_SEVERITY_STYLE: dict[str, str] = {
    "critical": COLOR_CRIMSON,
    "high": COLOR_AMBER,
    "medium": "yellow",
    "low": COLOR_STEEL,
}

_SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low")

#: The one reach phrase the recap is allowed to print, lower-cased for prose.
#: Sourced from the label SSOT so the panel, the PDF cards and the web KPI table
#: cannot drift into three wordings for one concept.
_FULL_COMPROMISE_PHRASE: str = compromise_reach_label_short(
    CompromiseClass.DOMAIN_BREAKER
).lower()


@dataclass(frozen=True)
class RecapPath:
    """The headline validated path, node/edge labels already display-ready.

    ``nodes`` are domain-suffix-stripped and ``mark_sensitive``-wrapped by the
    orchestration seam; the widget passes them through to the shared renderer.
    The renderer replaces the final node visually with the crimson terminus.
    """

    nodes: tuple[str, ...]
    edges: tuple[str, ...]
    compromise_class: str
    source: str


@dataclass(frozen=True)
class ScanRecapModel:
    """Everything the recap renders, resolved once by the orchestration seam."""

    domain: str
    outcome: Outcome
    findings: FindingsSummary
    # Every OTHER domain this run proved it compromised. The subject carries the
    # headline and every figure below it, so a second compromised domain is
    # stated in its own right rather than being dropped — the panel must not let
    # a reader infer that one domain fell when several did.
    also_compromised: tuple[str, ...] = field(default_factory=tuple)
    # The report's own coverage label ("1 assessed · 2 discovered"), set only
    # when this engagement saw a domain it never enumerated. Same wording as the
    # PDF cover and the LITE footer, from the same formatter.
    scope_label: str = ""
    headline_path: RecapPath | None = None
    # Attack-path cardinalities, resolved by the orchestration seam from the
    # counts SSOT (:mod:`adscan_internal.services.attack_path_counts`) so the
    # panel states the SAME figures the client's report states. Never a raw
    # graph-walk enumeration: that quantity is combinatorial, depth-sensitive
    # and status-blind, and it is barred from every human-facing surface.
    paths_total: int = 0
    paths_full_domain_compromise: int = 0
    # Of ``paths_full_domain_compromise``, the routes walked end to end. Only
    # ``domain_breaker`` routes: a walked Tier 0 foothold is not a walked route
    # to full domain compromise, so it must not silence "none walked end to end".
    paths_full_domain_compromise_proven: int = 0
    ttc_label: str | None = None
    ttfc_label: str | None = None
    report_path: str | None = None
    try_next: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    # Collapsed outbound fan-out "capability nodes" (privilege blast radius):
    # one line per (source principal, edge kind, target tier) that fans out to
    # many targets, resolved once by the orchestration seam via the rollup SSOT
    # (:mod:`adscan_internal.services.attack_fanout_rollup`). Empty when no
    # source fans out past the collapse floor.
    fanout: tuple[FanoutStep, ...] = field(default_factory=tuple)
    # Titles of the core phases that never completed, set only for the
    # ``incomplete`` outcome (from the phase-catalog SSOT, in pipeline order).
    missing_phases: tuple[str, ...] = field(default_factory=tuple)
    # The domain verdict (``compromise_verdict``): its kind and the short phrase
    # the headline prints. Empty when it could not be resolved, in which case
    # the headline claims nothing beyond the absence of a proven compromise.
    verdict_kind: str = ""
    verdict_phrase: str = ""
    verdict_sentence: str = ""
    # The engagement-scope disclosure, from the tier-shared SSOT. Empty when the
    # run had no asset scope. ``asset_scope_lines`` holds one line per
    # population, never merged: the objects the client excluded, and the ones
    # ADscan could not confirm as within the scope and left alone.
    # ``asset_scope_statement`` is the record-only fallback when the scan did
    # not stamp the per-domain blocks.
    asset_scope_lines: tuple[str, ...] = field(default_factory=tuple)
    asset_scope_statement: str = ""


#: Verdict kinds whose routes to domain compromise were mapped and not run.
_UNEXECUTED_VERDICTS = frozenset({"routes_awaiting_operator", "routes_not_executed"})
#: Headline when no verdict was resolved: true without any further evidence.
_UNJUDGED_PHRASE = "no full compromise proven"


def recap_hairline() -> Text:
    """Return the dim hairline separator used across the recap and CTA."""
    return Text("─" * _HAIRLINE_WIDTH, style="dim")


def _headline(model: ScanRecapModel) -> Text:
    """Render the top outcome line for each of the three states."""
    domain = Text(mark_sensitive(model.domain, "domain"), style="bold")
    if model.outcome == "domain_compromised":
        return Text.assemble(
            Text("★ DOMAIN COMPROMISED", style=f"bold {COLOR_CRIMSON}"),
            Text("   "),
            domain,
            Text("   "),
            Text(_FULL_COMPROMISE_PHRASE, style="dim"),
        )
    if model.outcome == "incomplete":
        return Text.assemble(
            Text("ASSESSMENT INCOMPLETE", style=f"bold {COLOR_AMBER}"),
            Text("   "),
            domain,
        )
    if model.outcome == "findings" or model.verdict_phrase:
        # The verdict SSOT (``adscan_core.reporting.compromise_verdict``) words
        # it. "Held" is only ever its own claim, made when every route was
        # attempted; a mapped route nobody executed is stated as such, in amber,
        # because it is the opposite of reassurance.
        unexecuted = model.verdict_kind in _UNEXECUTED_VERDICTS
        return Text.assemble(
            domain,
            Text("   "),
            Text(
                model.verdict_phrase or _UNJUDGED_PHRASE,
                style=COLOR_AMBER if unexecuted else "dim",
            ),
        )
    return Text.assemble(
        domain,
        Text("   "),
        Text("no findings surfaced", style="dim"),
    )


#: How many further compromised domains the recap names before it counts them.
#: The panel is a digest; past a handful of names the list stops being readable
#: and the number is the finding.
_ALSO_COMPROMISED_NAMES_MAX: int = 3


def _also_compromised_line(model: ScanRecapModel) -> Text | None:
    """Name the other domains this run compromised, or ``None``.

    The headline can only carry one domain, and every figure in the panel is
    scoped to it. Without this line a run that took over three domains would
    read as a run that took over one.
    """
    others = tuple(name for name in model.also_compromised if name)
    if not others:
        return None
    shown = others[:_ALSO_COMPROMISED_NAMES_MAX]
    names = ", ".join(mark_sensitive(name, "domain") for name in shown)
    remaining = len(others) - len(shown)
    if remaining > 0:
        names = f"{names} and {remaining} more"
    return Text(f"Also compromised: {names}", style="dim")


def _scope_line(model: ScanRecapModel) -> Text | None:
    """Render the coverage label when a domain was seen but never enumerated.

    A trusted domain ADscan only learned the NAME of is real, unmeasured attack
    surface — worth stating — but it is not coverage, and none of the figures
    above it account for one. The label comes from the report formatter, so the
    panel and the client document count scope the same way.
    """
    if not model.scope_label:
        return None
    return Text(
        f"Scope   {model.scope_label} (trusted domains, not enumerated)",
        style="dim",
    )


def _asset_scope_lines(model: ScanRecapModel) -> list[Text]:
    """Render the engagement-scope lines, one per population.

    The objects the client excluded and the ones ADscan could not confirm as
    within the scope are different facts, so each gets its own line. Empty when
    the run had no asset scope. Wording from the tier-shared SSOT.
    """
    if model.asset_scope_lines:
        return [Text(f"Scope   {line}", style="dim") for line in model.asset_scope_lines]
    if model.asset_scope_statement:
        return [Text(model.asset_scope_statement, style="dim")]
    return []


def _paths_line(model: ScanRecapModel) -> Text | None:
    """Render the attack-path count clause, in the report's own words.

    The recap prints the SAME sentence the client's exposure report opens with
    ("22 of 33 identified attack paths reach full domain compromise"), from the
    same computation, so the two documents cannot state different answers to one
    question seconds apart.

    Three wordings are deliberate:

    * "identified" is the inventory word, because the total includes avenues the
      environment's own configuration already closed. Calling that set
      "validated" would claim evidence for paths ADscan never walked and would
      count the positive hardening bucket as exposure.
    * The reach phrase comes from the label SSOT, not from this file.
    * When nothing was walked end to end, the clause says so. Otherwise a run
      headed "no full compromise: this domain held" would sit directly above a
      line reading "reach full domain compromise" and read as a contradiction.

    It gets its OWN line rather than sharing the timing line: joined, the two
    ran to ~84 columns and wrapped on an 80-column terminal, leaving a single
    orphaned word under the separator.
    """
    total = max(0, int(model.paths_total))
    if total <= 0:
        return None
    plural = "" if total == 1 else "s"
    reached = max(0, int(model.paths_full_domain_compromise))
    if reached <= 0:
        return Text(
            f"{total} identified attack path{plural}, "
            f"none reaching {_FULL_COMPROMISE_PHRASE}",
            style="dim",
        )
    verb = "reaches" if reached == 1 else "reach"
    clause = (
        f"{reached} of {total} identified attack path{plural} "
        f"{verb} {_FULL_COMPROMISE_PHRASE}"
    )
    if max(0, int(model.paths_full_domain_compromise_proven)) <= 0:
        clause += ", none walked end to end"
    return Text(clause, style="dim")


def _timing_line(model: ScanRecapModel) -> Text | None:
    """Render the dim time-to line beneath the headline."""
    if model.outcome == "incomplete":
        missing = " and ".join(model.missing_phases) or "The core assessment phases"
        verb = "was" if len(model.missing_phases) == 1 else "were"
        return Text(
            f"{missing} {verb} not completed for this domain, so this run "
            "cannot say whether it held. The findings below are what the "
            "checks that did run observed. Reopen this workspace and choose "
            "Resume to finish them (give ADscan more memory first if a stage "
            "stopped for memory).",
            style=COLOR_AMBER,
        )
    if model.outcome == "domain_compromised":
        if model.ttc_label:
            return Text(f"Proven in {model.ttc_label}", style="dim")
        return None
    if model.outcome == "findings":
        if model.ttfc_label:
            return Text(f"First credential in {model.ttfc_label}", style="dim")
        return None
    # clean: a graceful, honest paragraph — no dead-end framing.
    return Text(
        "No attack paths, no misconfigurations, and no exposed credentials in "
        "the scanned scope. A well-hardened domain, a narrow scan surface, or "
        "both.",
        style="dim",
    )


def _path_block(model: ScanRecapModel) -> RenderableType | None:
    """Render the headline path via the shared compromise taxonomy renderer.

    Domain-compromise → the full vertical chain terminating at the crimson
    ``★ DOMAIN COMPROMISED`` glyph (:func:`compromise_render.render_path_chain`,
    the same renderer the interactive attack_paths view uses). Findings with a
    Tier 0 reach → a dense "Closest reach" one-liner that terminates at the REAL
    target node, not the domain-compromise glyph (nomenclature rule: an auth edge
    onto a Tier 0 asset is a foothold, control pending — never "compromised").
    Any render failure degrades gracefully, then to nothing — the recap must
    never crash on path data.
    """
    path = model.headline_path
    if path is None or len(path.nodes) < 2:
        return None

    # Lazy import: keeps the widget importable in isolation and reuses the SSOT
    # badge/reach vocabulary (visual + label consistency with attack_paths).
    from adscan_internal.cli import compromise_render as cr

    klass = cr.coerce_class(path.compromise_class)
    nodes = list(path.nodes)
    edges = list(path.edges)
    n_hop = len(edges) or 1

    try:
        if model.outcome == "domain_compromised":
            if edges and len(edges) == len(nodes) - 1:
                return cr.render_path_chain(
                    nodes=nodes,
                    edges=edges,
                    klass=klass,
                    n_hop=n_hop,
                )
            # Malformed edge/node counts: the shared summary line terminates at
            # the DOMAIN COMPROMISED glyph, which is correct for a breaker.
            return cr.render_path_summary_line(
                klass=klass,
                n_hop=n_hop,
                source=path.source or nodes[0],
                primary_edge=edges[-1] if edges else "",
            )
        # findings: "Closest reach" — terminate at the real target node.
        return Group(
            Text("Closest reach", style="dim"),
            _closest_reach_line(cr, klass, path, nodes, edges),
        )
    except Exception:  # noqa: BLE001 - degrade gracefully, never crash exit
        return None


def _closest_reach_line(cr, klass, path: RecapPath, nodes: list[str], edges: list[str]) -> Text:
    """Return the honest one-liner for a Tier 0 foothold (control pending).

    Renders the path FAITHFULLY for any hop count. It follows the real
    ``nodes``/``edges`` chain: the source, its REAL first edge, the node that
    first hop reaches, then — for a multi-hop path — an ellipsis standing in for
    the omitted middle, terminating at the real target node with the SSOT reach
    phrase. It NEVER pairs the source with a non-adjacent edge (the old
    first-node ↔ last-edge splice fabricated a false relationship on any path
    longer than one hop, e.g. ``jon.snow -> MemberOf -> DOMAIN CONTROLLERS``).

    Termination is the real target node (e.g. ``DC01``), never the
    ``★ DOMAIN COMPROMISED`` glyph — the target is reached, its control unproven.

    Shapes:
        1-hop:   ``badge  source -> edge -> target   reach``
        n-hop:   ``badge  source -> first_edge -> next_node -> … -> target   reach``
    """
    source = path.source or (nodes[0] if nodes else "")
    target = nodes[-1] if nodes else ""
    first_edge = edges[0] if edges else ""
    arrow = Text(" -> ", style="dim")

    line = Text.assemble(
        cr.class_badge(klass),
        Text("  "),
        Text(source, style="bold"),
    )
    if first_edge:
        # The node the first (real, adjacent) hop actually reaches. For a
        # single-hop path this IS the target.
        next_node = nodes[1] if len(nodes) > 1 else target
        line.append_text(arrow)
        line.append(first_edge, style="italic")
        line.append_text(arrow)
        line.append(next_node, style="bold")
        # More than one hop: elide the middle with an ellipsis, then the real
        # target. The full chain lives in the ``attack_paths`` REPL command.
        if len(nodes) > 2:
            line.append_text(arrow)
            line.append("…", style="dim")
            line.append_text(arrow)
            line.append(target, style="bold")
    # The reach phrase on its own line: run on after the chain it wrapped
    # mid-sentence at 80 columns and read as part of the route.
    line.append("\n")
    line.append_text(cr.class_reach(klass))
    return line


def _findings_block(model: ScanRecapModel) -> list[RenderableType]:
    """Render the severity strip plus the top findings, or [] when empty."""
    summary = model.findings
    if summary.total <= 0:
        return []

    strip = Text("Findings   ", style="bold")
    for index, severity in enumerate(_SEVERITY_ORDER):
        if index:
            strip.append(" · ", style="dim")
        count = getattr(summary, severity)
        strip.append(str(count), style=_SEVERITY_STYLE[severity])
        strip.append(f" {severity}", style="dim")

    out: list[RenderableType] = [strip]
    if summary.top:
        out.append(Text("─" * 51, style="dim"))
        table = Table.grid(expand=True, padding=(0, 1))
        table.add_column(justify="left", ratio=1)
        table.add_column(justify="right", no_wrap=True)
        for row in summary.top:
            style = _SEVERITY_STYLE.get(row.severity, "dim")
            label = Text.assemble(
                Text("● ", style=style),
                Text(row.title, style="dim"),
            )
            tag = Text(f"[{row.severity}]", style=style)
            table.add_row(label, tag)
        out.append(table)
    return out


# Business-phrased verb per edge kind (nomenclature standard — the client
# headline never carries the raw offensive edge token; the raw relation lives
# only in the dim technical sub-line). Keyed on the SSOT :class:`EdgeKind`.
_FANOUT_VERB: dict[EdgeKind, str] = {
    EdgeKind.CONTROL: "controls",
    EdgeKind.ESCALATION: "can escalate against",
    EdgeKind.DERIVED: "has proven control over",
    EdgeKind.AUTH: "can reach",
}


def _fanout_capability_phrase(step: FanoutStep) -> str:
    """Return the client-safe capability phrase for one collapsed fan-out step.

    Example: ``"controls 4,996 objects via one delegated right"``. No raw edge
    name (nomenclature standard) — the technical relation is rendered separately
    in the dim sub-line.
    """
    verb = _FANOUT_VERB.get(step.edge_kind, "reaches")
    noun = "hosts" if step.edge_kind is EdgeKind.AUTH else "objects"
    tail = " via one delegated right" if step.edge_kind is EdgeKind.CONTROL else ""
    return f"{verb} {step.count:,} {noun}{tail}"


def render_fanout_capability_lines(
    steps: tuple[FanoutStep, ...],
    *,
    with_header: bool = True,
) -> list[RenderableType]:
    """Render collapsed fan-out capability nodes as client-safe headline lines.

    Shared by the end-of-scan recap and the ``attack_paths`` listing so the
    "privilege blast radius" finding reads identically on both surfaces. Each
    step becomes one headline (fanning-out principal, business-phrased blast
    radius, tier, severity dot) plus a dim technical sub-line (the raw right and
    a bounded evidence sample). Returns ``[]`` for no steps.

    Args:
        steps: The collapsed :class:`FanoutStep` capability nodes.
        with_header: Prepend the bold ``Privilege blast radius`` header.
    """
    if not steps:
        return []

    out: list[RenderableType] = []
    if with_header:
        out.append(Text("Privilege blast radius", style="bold"))
    for step in steps:
        sev = step.severity.value.lower()
        sev_style = _SEVERITY_STYLE.get(sev, "dim")
        headline = Text.assemble(
            Text("● ", style=sev_style),
            Text(mark_sensitive(step.source_label.split("@")[0], "user"), style="bold"),
            Text("  "),
            Text(_fanout_capability_phrase(step), style="dim"),
            Text("  "),
            Text(step.tier_label, style=COLOR_STEEL),
        )
        out.append(headline)

        detail = Text("    ", style="dim")
        detail.append(f"via {step.edge_relation}", style="dim")
        if step.sample_target_labels:
            shown = step.sample_target_labels[:3]
            sample = ", ".join(
                mark_sensitive(label.split("@")[0], "hostname") for label in shown
            )
            detail.append("  ·  e.g. ", style="dim")
            detail.append(sample, style="dim")
            if step.count > len(shown):
                detail.append(" …", style="dim")
        out.append(detail)
    return out


def _fanout_block(model: ScanRecapModel) -> list[RenderableType]:
    """Render the recap "Privilege blast radius" section, or [] when empty.

    Each collapsed capability node concentrates what would otherwise be N
    near-identical rows into a single high-value finding — the blast-radius
    count is itself the deliverable.
    """
    return render_fanout_capability_lines(model.fanout)


def _try_next_block(model: ScanRecapModel) -> list[RenderableType]:
    """Render the ``Try next`` verb list, or [] when there is nothing to add."""
    if not model.try_next:
        return []
    out: list[RenderableType] = [Text("Try next", style="bold")]
    out.append(command_description_grid(model.try_next))
    return out


def command_description_grid(
    rows: "list[tuple[str, str]] | tuple[tuple[str, str], ...]",
    *,
    indent: int = 2,
    verb_style: str | None = None,
    desc_style: str = "dim",
) -> Table:
    """The ONE renderer of a command / description table in the end-of-run recap.

    A two-column grid: the command never wraps and the description wraps inside
    its own column, so a narrow terminal (80 columns) cannot push a description
    under the command. Every command list of the recap family ("Try next",
    "Generate the client deliverable", the legacy "Next" panel) goes through
    here; a hand-padded ``verb.ljust(width) + description`` line wraps into the
    command column, which is the defect this replaced (15.1.0 gate, terminal-ux).
    """
    grid = Table.grid(padding=(0, 4), expand=False)
    grid.add_column(no_wrap=True, overflow="ignore")
    grid.add_column(ratio=1, overflow="fold")
    style = verb_style or f"bold {ADSCAN_PRIMARY_BRIGHT}"
    for verb, desc in rows:
        grid.add_row(Text(" " * indent + str(verb), style=style), Text(str(desc), style=desc_style))
    return grid


def _report_line(model: ScanRecapModel) -> Text | None:
    """Render the report-path line. The path is a literal Text (MarkupError-safe)."""
    if not model.report_path:
        return None
    return Text.assemble(
        Text("Report   ", style="bold"),
        Text(model.report_path, style=ADSCAN_PRIMARY_BRIGHT),
    )


def build_recap_body(model: ScanRecapModel) -> RenderableType:
    """Return the recap body as a Rich ``Group`` (no CTA — that is tier-gated).

    Layout: headline · hairline · timing/verdict · other compromised domains ·
    attack-path counts · coverage scope · optional path block · optional findings
    strip + top-list · optional ``Try next`` · optional report line. Each section
    is skipped cleanly when its data is absent, so all three outcome states
    render from the same function.
    """
    parts: list[RenderableType] = [_headline(model), recap_hairline()]

    timing = _timing_line(model)
    if timing is not None:
        parts.append(timing)

    # Why the mapped routes did not run, stated once under the headline: a route
    # awaiting an operator and a route the policy excludes are different facts.
    if model.verdict_kind in _UNEXECUTED_VERDICTS and model.verdict_sentence:
        parts.append(Text(model.verdict_sentence, style="dim"))

    also = _also_compromised_line(model)
    if also is not None:
        parts.append(also)

    paths = _paths_line(model)
    if paths is not None:
        parts.append(paths)

    scope = _scope_line(model)
    if scope is not None:
        parts.append(scope)

    parts.extend(_asset_scope_lines(model))

    path_block = _path_block(model)
    if path_block is not None:
        parts.append(Text(""))
        parts.append(path_block)

    findings = _findings_block(model)
    if findings:
        parts.append(Text(""))
        parts.extend(findings)

    fanout = _fanout_block(model)
    if fanout:
        parts.append(Text(""))
        parts.extend(fanout)

    try_next = _try_next_block(model)
    if try_next:
        parts.append(Text(""))
        parts.extend(try_next)

    report = _report_line(model)
    if report is not None:
        parts.append(Text(""))
        parts.append(report)

    return Group(*parts)


__all__ = [
    "Outcome",
    "RecapPath",
    "ScanRecapModel",
    "build_recap_body",
    "recap_hairline",
    "render_fanout_capability_lines",
]
