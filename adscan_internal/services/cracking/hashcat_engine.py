"""hashcat backend for the cracker-agnostic effort engine.

:class:`HashcatEngine` is a thin adapter that puts the already-shipped hashcat
tier runner (:func:`adscan_internal.services.background_jobs.cracking_job._run_hashcat_tier_impl`)
behind the :class:`~adscan_internal.services.cracking.crack_engine.CrackEngine`
protocol so the effort engine can pick between hashcat (GPU/Linux) and John
(CPU/Windows) polymorphically.

It introduces NO new command construction: ``run`` delegates to the existing
runner, which owns the exact ``hashcat -m <mode> --username --show ...`` argv,
so the command hashcat receives for a given tier stays byte-identical to today.
The engine only translates the neutral :class:`~adscan_internal.services.cracking.hash_kind.HashKind`
into a hashcat mode, forwards the tier's wordlist and rule file, and adapts the
runner's ``{username: password}`` output into a :class:`CrackResult`.
"""

from __future__ import annotations

import os
from types import SimpleNamespace
from typing import TYPE_CHECKING, Callable, Optional

from adscan_internal.services.cracking.crack_engine import (
    BOUNDED_BY_DEVICE_BUSY,
    BOUNDED_BY_ENGINE_FAILURE,
    AbortCheck,
    CrackResult,
    StatusSink,
)
from adscan_internal.services.cracking.hash_kind import HashKind, hashcat_mode_for

if TYPE_CHECKING:
    from adscan_internal.services.cracking_wordlist_policy import EffortTier


class HashcatEngine:
    """Run an effort tier through the existing hashcat tier runner.

    Implements the :class:`~adscan_internal.services.cracking.crack_engine.CrackEngine`
    protocol. The runner it delegates to reads its executor from a shell-shaped
    object's ``run_command`` attribute, so the injected ``command_executor`` is
    wrapped into exactly that shape — letting tests inject a fake without a real
    shell.
    """

    name = "hashcat"

    def __init__(self, command_executor: Callable[..., object]) -> None:
        """Store the command executor the delegated runner will use.

        Args:
            command_executor: A callable with the same signature as
                ``shell.run_command`` — invoked to launch hashcat and its
                ``--show`` potfile read. Injectable for tests.
        """
        self._command_executor = command_executor

    def run(
        self,
        tier: EffortTier,
        hash_file: str,
        *,
        hash_kind: str,
        runtime_seconds: Optional[int] = None,
        status_sink: Optional[StatusSink] = None,
        abort_check: Optional[AbortCheck] = None,
    ) -> CrackResult:
        """Run ``tier`` against ``hash_file`` via the existing hashcat runner.

        Args:
            tier: The effort tier (base wordlist x optional rules) to run.
            hash_file: Path to the file of hashes to attack.
            hash_kind: Neutral hash identifier (a :class:`HashKind` value, e.g.
                ``"asrep"``); mapped to a hashcat ``-m`` mode internally.
            runtime_seconds: Wall-clock ceiling, forwarded as hashcat
                ``--runtime``. ``None`` runs uncapped.
            status_sink: Optional live-progress callback, fed each
                ``--status-json`` tick the runner parses.
            abort_check: Optional predicate polled while the crack streams;
                ``True`` stops hashcat gracefully and keeps every plaintext it
                had already written to the potfile.

        Returns:
            A :class:`CrackResult` carrying every recovered ``username ->
            password`` pair, the ``"hashcat"`` engine name, the rule set applied
            (the rule file's basename, or ``None`` when the tier ran ruleless),
            and the tier name.
        """
        # Import lazily to avoid a services -> background_jobs import at module
        # load and to keep the delegated command construction the single SSOT.
        from adscan_internal.services.background_jobs.cracking_job import (  # noqa: PLC0415
            _run_hashcat_tier_impl,
        )

        mode = hashcat_mode_for(HashKind(hash_kind))
        shell = SimpleNamespace(run_command=self._command_executor)
        failures: list[str] = []
        untried: list[str] = []
        sources: dict[str, dict] = {}
        found: list[frozenset] = []
        # Why the one cracking device kept this tier from walking its candidate
        # set, when it did. This lane is the SCAN FLOW, so its wait for the
        # device is bounded: a refusal has to come back as a declared boundary,
        # never as a tier that ran and found nothing, and never as a hang.
        device: list[str] = []
        recovered = _run_hashcat_tier_impl(
            shell,
            hash_file,
            tier.base_path,
            mode,
            rules_path=tier.rule_path,
            runtime_seconds=runtime_seconds,
            status_sink=status_sink,
            abort_check=abort_check,
            rule_rung=tier.rule_rung,
            failure_sink=failures.append,
            wide_untried_sink=untried.append,
            source_sink=sources.update,
            tier_name=tier.name,
            found_sink=found.append,
            device_sink=device.append,
            # A tier that resumes an earlier cut-short run of the same pass
            # (hashcat ``--skip``); ``None`` starts from the first word.
            **(
                {"skip_words": int(tier.skip_words)}
                if getattr(tier, "skip_words", None)
                else {}
            ),
        )
        recovered = dict(recovered or {})
        # What the pot already held when this tier began is harvested, never
        # credited to the tier. No report (no pot read) means nothing to split.
        carried = (
            frozenset(
                str(u).strip().casefold()
                for u in recovered
                if str(u).strip().casefold() not in found[-1]
            )
            if found
            else frozenset()
        )
        ruleset = os.path.basename(tier.rule_path) if tier.rule_path else None
        # A pass hashcat ended in an error did not walk its candidate set. It is
        # declared as a boundary, never read as "tested, nothing found". A pass
        # the cracking device was not free for is the same kind of boundary with
        # a different cause, so it gets its own token rather than being filed as
        # an engine failure the cracker never had.
        failed = bool(failures)
        device_busy = bool(device)
        boundary = ""
        if device_busy:
            boundary = BOUNDED_BY_DEVICE_BUSY
        elif failed:
            boundary = BOUNDED_BY_ENGINE_FAILURE
        return CrackResult(
            recovered=recovered,
            wide_candidates_untried=untried[0] if untried else "",
            engine=self.name,
            ruleset=ruleset,
            tier_name=tier.name,
            truncated=bool(boundary),
            bounded_by=boundary,
            recovered_sources=sources,
            carried_over=carried,
        )
