"""Context-aware password candidate engine: the deterministic, offline pieces.

The words a pentester would try by hand for a specific client and account (the
site city, the street and district, the business and service vocabulary, the
country's own sports clubs and places) lead the crack and reorder the spray
candidates, without ever adding a sign-in attempt. This package holds the pure,
data-only building blocks the miner (``custom_wordlist_service``) consumes:

* :mod:`~adscan_core.password_context.service_vocabulary` — the curated map from
  a product keyword (an SPN service class, a host label, an account name) to the
  words an administrator of that product uses.
* :mod:`~adscan_core.password_context.ranking` — the per-provenance quota and
  frequency ranking that replaces the alphabetical cap starvation.
* :mod:`~adscan_core.password_context.org_context` — the directory-to-token
  extractors for the organisation-wide context sources (site, business,
  services, naming, files).

Everything here is stdlib only and importable everywhere. The miner wires these
in; no module outside the miner mines seed words (a structural guard locks it).
"""

from __future__ import annotations
