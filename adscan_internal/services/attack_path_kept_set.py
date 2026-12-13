"""Drop decisions of the attack-path postprocessing are taken against the KEPT set.

Several postprocessing rules drop a record BECAUSE OF another one: a route
contained in a longer one, a prefix dominated by its super-path, an
authenticated twin folded into its representative, a well-known-group copy of
the unauthenticated entry's route. Each of them used to decide against every
record it had seen, including records the same rule (or a later step of it)
went on to drop. A record that was itself dropped then still dropped another:
``{A, B}`` kept both, ``{A, C}`` kept C, but ``{A, B, C}`` kept only B, because
C dropped A and B then dropped C. The listing lost a distinct route depending
on which other records happened to exist.

The principle, for every such rule: **a record that is dropped never drops
another.** A drop stands only while at least one of the records it was dropped
because of is kept. :class:`KeptSetLedger` is the one implementation:

* the rule records each drop with EVERY record that justifies it
  (:meth:`KeptSetLedger.drop`), never only the first one found;
* :meth:`KeptSetLedger.settle` judges again every drop that rested on a record
  which is itself dropped, asking the rule (``recheck``) which KEPT records drop
  it; with none, the record is reinstated. A reinstated record drops nothing, so
  settling only ever ADDS records.

A rule whose reason is kept by construction (an exact duplicate folded into the
copy it keeps, a fold into a representative emitted in the same step) is
monotonic already and does not need the ledger; the guard
``tests/unit/services/test_attack_path_drop_rules_use_kept_set.py`` lists every
rule with which of the two it is.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from typing import Any

Record = dict[str, Any]

#: ``recheck(record, is_kept) -> reasons``: the records that drop ``record`` on
#: the rule's own grounds among the records ``is_kept`` accepts. Empty means the
#: record is reinstated.
Recheck = Callable[[Record, Callable[[Record], bool]], list[Record]]


class KeptSetLedger:
    """The kept set of one rule run, and why each dropped record was dropped.

    Records are tracked by identity (``id``), in the order given at
    construction, which is the order :meth:`settle` returns.
    """

    def __init__(self, records: Sequence[Record]) -> None:
        self._order: list[Record] = list(records)
        self._reasons: dict[int, list[Record]] = {}

    @property
    def records(self) -> list[Record]:
        """Every record of the run, in order (kept and dropped)."""
        return list(self._order)

    def drop(self, record: Record, because_of: Iterable[Record]) -> None:
        """Record that ``record`` is dropped because of each of ``because_of``.

        Called again for the same record, the reasons accumulate.
        """
        reasons = [other for other in because_of if other is not record]
        if not reasons:
            return
        self._reasons.setdefault(id(record), []).extend(reasons)

    def is_dropped(self, record: Record) -> bool:
        """Whether ``record`` currently stands dropped."""
        return id(record) in self._reasons

    def is_kept(self, record: Record) -> bool:
        """Whether ``record`` currently stands kept."""
        return id(record) not in self._reasons

    def reasons(self, record: Record) -> list[Record]:
        """The records ``record`` was dropped because of (empty when kept)."""
        return list(self._reasons.get(id(record), ()))

    def settle(self, *, recheck: Recheck | None = None) -> list[Record]:
        """Re-judge every drop against the kept set; return the kept set in order.

        A drop whose reasons are all kept stands. A drop with a reason that is
        itself definitively dropped is judged again, once each of its reasons is
        decided, by ``recheck`` against the records kept at that point: it stands
        on the reasons ``recheck`` returns, or the record is reinstated when there
        are none. Without ``recheck`` it stands only on its reasons that are kept.
        A group of drops whose reasons point only at one another is broken by
        judging its first record (in order) against the kept set, so a cycle never
        drops all of its records. Reinstating never drops anything.
        """
        kept_ids = {id(record) for record in self._order if id(record) not in self._reasons}
        final_dropped: set[int] = set()

        def _is_kept(other: Record) -> bool:
            return id(other) in kept_ids

        def _judge(record: Record) -> None:
            key = id(record)
            reasons = self._reasons.get(key, [])
            again = (
                recheck(record, _is_kept)
                if recheck is not None
                else [other for other in reasons if id(other) in kept_ids]
            )
            if again:
                self._reasons[key] = list(again)
                final_dropped.add(key)
            else:
                self._reasons.pop(key, None)
                kept_ids.add(key)

        while True:
            changed = False
            undecided: list[Record] = []
            for record in self._order:
                key = id(record)
                if key in kept_ids or key in final_dropped:
                    continue
                reasons = self._reasons.get(key, [])
                if any(
                    id(other) not in kept_ids and id(other) not in final_dropped
                    for other in reasons
                ):
                    undecided.append(record)  # a reason is still undecided
                    continue
                if all(id(other) in kept_ids for other in reasons):
                    final_dropped.add(key)
                else:
                    _judge(record)
                changed = True
            if changed:
                continue
            if not undecided:
                break
            # Drops that rest only on one another (no kept record decides any of
            # them): judge the first in order against the kept set, so the cycle
            # never takes every one of its records with it.
            _judge(undecided[0])
        return [record for record in self._order if id(record) in kept_ids]


__all__ = ["KeptSetLedger", "Recheck"]
