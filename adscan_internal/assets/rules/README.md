# Hashcat rule files

Rule files (`-r`) mangle each wordlist candidate into many variants during a
hashcat attack. ADscan resolves them through
`adscan_internal.cli.cracking.resolve_rules_path(name)`, which searches:

1. **This bundled directory** (`adscan_internal/assets/rules/`) — ships small,
   always-available rules.
2. **The managed rules directory** under the ADscan home
   (`~/.adscan/wordlists/rules/` on the host ↔ `/opt/adscan/wordlists/rules/`
   in the container) — where large rules are placed by the operator or a
   wordlist installer.
3. **The John the Ripper rules directory** the runtime ships
   (`<tools>/john/run/rules/`), where the images carry the full OneRule.

## Bundled

- `best64.rule` — the canonical hashcat *best64* rule set (~77 rules). Cheap
  and safe to layer on top of any wordlist, including the large bundled lists,
  and mandatory for the slower AES Kerberos modes.
- `OneRuleToRuleThemStill-10k.rule` — the frequency-ordered 10,000-rule prefix
  of `OneRuleToRuleThemStill.rule`, committed as the effort-ladder's
  *intermediate* rung between `best64` (77) and the full OneRule (48,414). It
  lets the time-budgeted `thorough` tier scale into the 94M audit base on a mid
  GPU (or downgrade to it from the full set) instead of collapsing straight to
  `best64`. Small (~81 KB) and always available. See
  `adscan_internal/services/cracking_wordlist_policy.py` `_RULE_LADDER`.

## Managed or shipped with John (not bundled)

- `OneRuleToRuleThemStill.rule` — the large community rule set (~49.5k rules,
  ~1.6 MB). Too large to commit; it is the effort-ladder's `thorough` **top
  rung** (index 3) and the custom-targeted tier's rule set. The resolver
  (`cracking_wordlist_policy._resolve_rule_asset_path`, the one resolver; the
  cli's `resolve_rules_path` delegates to it) looks for it in
  `~/.adscan/wordlists/rules/` and then in the rules directory of the John the
  Ripper build the runtime ships (`<tools>/john/run/rules/`), which is where the
  PRO and LITE images carry it: the launcher does not mount `wordlists/` from
  the host. When it is absent a tier steps down to the bundled
  `OneRuleToRuleThemStill-10k.rule` (then `best64.rule`), never to a run with no
  rules. Upstream: https://github.com/stealthsploit/OneRuleToRuleThemStill
