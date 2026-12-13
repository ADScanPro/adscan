# Changelog

All notable changes to ADscan are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

<!-- Entries live in changelog.d/ (appliance/changelog.d/ for the appliance) until the release cut: scripts/changelog_fragments.py preview. -->

<!-- release-cut: release notes describe what shipped for a CLI reader. Web-platform plumbing, internal tooling, lab and build fixes are dropped here, not shortened; platform changes belong in appliance/CHANGELOG.md. -->

## [15.1.0] - 2026-12-13

### Added

- ADscan now checks the cleanup account before a revert needs it, so a mistyped password no longer surfaces mid-scan as a change left for manual cleanup. It looks the account up with the scan account first, which reports a missing, disabled, locked or expired account without signing in as it, and otherwise signs in as it once, through the account-lockout guard. The message names what went wrong and what to do, and a rejected password is never tried again. An account that cannot sign in is set aside for that scan, which runs as if none had been given, and the report says why. `adscan doctor --cleanup-account-only` runs only this check.
- [PRO] PRO now includes a web console that runs on your own machine. `adscan web up` starts it on localhost, port 8080 by default, for a single operator. From it you launch assessments, follow the live console and the attack paths as they are found, and download the deliverable kit. Workspaces you assessed from the terminal open there too, with their findings and attack paths, and each later terminal run is added when it ends. Once installed it needs no internet access except to refresh the licence. `adscan web down`, `status`, `logs` and `purge` manage it. The console and the scan engine it drives always come from the same release: `adscan update` downloads the new pair, and if a download fails the console keeps running the previous one.
- Scan policies have a new "Accounts and privileges" group with four settings: create a local administrator on a computer that is not a domain controller, create a temporary account with domain-level privilege, add an existing account to a protected (Tier 0) group, and create computer accounts. They apply whatever technique a step uses, and a step whose setting is off is not executed, with the setting named in the report. In Audit the two that undo themselves are on, adding an existing account to a protected group is off because it leaves adminCount and the protected access list on the account, and computer accounts are on only when the cleanup account can delete them.
- The client documents now render in Spanish. Pass `--lang es` to `adscan ci`, `adscan deliver` or `adscan report`, or choose the report language in the Enterprise platform. The Security Assessment Report, the Playbook, the companion documents and the free exposure report are all covered. A document renders in Spanish only when its translation is complete, otherwise whole in English with a line saying so. Commands, Active Directory object and attribute names, event ids and MITRE names are never translated, so a remediation command runs exactly as printed.
- The engagement scope now holds the domains a scan may act on. Pass `--scope-domains` to `adscan ci` or `adscan start`, or use `scope domains add`, `remove` and `show` in the shell. A domain the list does not name is mapped but never acted on, and once a domain is kept out, ADscan refuses any connection of its own to that domain's controllers or host addresses before a packet leaves. DCSync and the credential dumps check the scope themselves, whoever starts them. The reports name the listed domains.
- Password cracking now starts from what the assessment already knows. Every recovered password is tried first against the hashes still unknown, a recovered pattern is rolled to each account's own date (`Summer2025!` becomes `Winter2023!`), and each account gets a short list built from its own context before the generic wordlists. Published lists for the active languages and, at the balanced and thorough levels, the 5.9 million Kaonashi14M entries the audit wordlist lacks follow, within the same time budget. Unattended scans now run the list built from your directory too.
- Broadcast name-resolution poisoning (LLMNR, NBT-NS, mDNS) is now its own finding, evidenced by the authentications ADscan captured on the network segment and graded account by account: a captured Tier 0 account is High until its password is recovered and Critical once it is, any other account Medium then High. Each captured account reads whether its password was recovered, held every pass or was recovered another way. The remediation covers LLMNR, NetBIOS, mDNS and WPAD, and says plainly that SMB signing stops relaying a captured authentication but not the capture or the offline cracking.
- DCSync now has a replication scope in the scan policy. Full replicates every account, as before, and feeds the password audit. Targeted replicates only what the rest of the assessment needs and does not already hold: krbtgt, one usable Domain Admin and one SQL Server sysadmin, so a hardened directory is not pulled and re-cracked in full. A second DCSync against a domain already compromised replicates krbtgt alone. Production-sensitive runs targeted, Audit and Lab / CTF full.
- The attack paths of a domain now open with an overview: where the routes start, the Start Here fix each one passes through, and the Tier 0 object it reaches, with how many routes run along each line and which carry a route executed end to end. Its title states the conclusion, for example "Fixing 4 issues cuts every attack path (28)", and its counts are the report's own.
- Every report can be rendered in Traditional Chinese for Taiwan (`--lang zh-TW`, or 繁體中文 on the platform): the exposure report, the Security Assessment Report, the AD Hardening Playbook, the control coverage report, the password hygiene report, the quick-start sheet and the ATT&CK Navigator page. Requirement titles of NIS2, DORA, ISO/IEC 27001, PCI DSS and CIS are ADscan's translation and say so on the page; ENS measures are quoted in Spanish, the language they are published in. The translation is awaiting review by a native speaker, and every render says so until that review is recorded.
- [PRO] adscan remediation simulate projects a chosen set of fixes onto a domain's attack graph: it rebuilds the graph as if the changes were made and reports which routes close, which remain, and which the changes reveal, with the recheck command that confirms it. A projection, never a result.
- The Ctrl+C menu of a running scan can now finish it early: the phases still to come are not run, pending changes are undone, and the report is written with what was found and states which phases did not run.
- [PRO] The AD Control Coverage Report now carries a corrective action plan, one entry per finding with its related framework measures, proposed correction, ADscan Priority, root cause (CWE), owner and target date for the client to fill in, status and closure evidence from a later re-test or assessment. Its layout follows the shape that Delegated Regulation (EU) 2025/1190 art. 13.2 and the ENS corrective action plan set out.
- [PRO] The deliverable kit now carries kit-integrity.json and SHA256SUMS.txt with the SHA-256 of every file, each document lists the SHA-256 of the assessment data it was built from, and the kit manifest records the digests, so a copy handed to an auditor can be checked with sha256sum -c.

### Changed

- An attack step now runs even when ADscan already holds the credential of its target, so every route is validated with its own material. The one exception is the account the scan runs as: a step that would take it over is not run and says so. The run result no longer reads "Domain compromise proven" for a route that stopped before its end in a domain another route had compromised.
- A delegation step now means what its target allows. Constrained delegation (with or without protocol transition), resource-based delegation, SPN relocation and the relayed delegation act as the domain controller's own account when they land on a domain controller, and the route continues to the domain with no credential read on it. On a member server they give local administrator access, and the route shows the credential read on that server before the server's own rights are used.
- Passwords no longer travel on a command line or in a container's configuration. When ADscan runs its engine in Docker, the value of `--password` or `-p`, the cleanup account secret and any other secret `ADSCAN_*` variable reach the engine as files in a private, read-only, memory-backed folder that is removed when the engine stops, and the process list and `docker inspect` show only a reference such as `@adscan-secret:ADSCAN_SCAN_PASSWORD`. To keep a password off your own command line too, set it in `ADSCAN_SCAN_PASSWORD` and pass `-p @adscan-secret:ADSCAN_SCAN_PASSWORD`; this also works on Windows. If the engine image is older than the launcher, a run that carries a password does not start and asks you to run `adscan update`, and the engine never sends a reference it could not resolve as a password.
- Scan policies now switch techniques, not access rights. A GenericAll, GenericWrite, WriteDacl, WriteOwner, Owns or AllExtendedRights step runs through whichever technique for its target the policy enables: shadow credentials, a targeted Kerberoast or a password reset on a user, shadow credentials or RBCD on a computer, adding a member on a group, Group Policy abuse on a Group Policy object, OU inheritance abuse on an organizational unit, or a replication-rights grant on the domain. Audit now runs the ones that undo on their own, including Group Policy abuse, whose created administrator removes the plant and is then deleted; RBCD is on when the cleanup account you supply is confirmed, before the attack steps start, to undo it; password reset stays off. The new `unrevertable_changes` setting decides whether a step no known account can undo is on by default. Whether a change can be undone is decided once, before the attack steps start, and a technique you turn on yourself always runs, with anything nobody can undo listed for cleanup. A rule a saved policy kept on an access right still applies until the policy is edited, and the policy disclosure says so.
- Password spraying now spends its attempts per account instead of per spray type. Before each pass ADscan rereads each account's lockout counter and tries that account's most likely password next. In order, that is a password found in the estate, a recovered pattern rolled to the account's date, the month or season of its last password change in its own language and hemisphere, its context or service word, its username, then a common password of its language. A run makes no more passes than before, and a later run continues where this one stopped. In `adscan start` you can review each pass first. Three new checks, Found Default Password, Service Word + Year and Common Password List, are off in Production-sensitive.
- After a full assessment compromises a domain, it validates every route the report lists with the credentials it then holds, resuming a partly proven route at its first unrun step. The `post_compromise_routes` setting caps how many, and a route the cap leaves out is reported as such. A partly validated route says where its unproven step sits, and every step that did not run says why.
- The exposure page pairs the share of ordinary accounts with a route to full domain compromise with how many of them hold a route ADscan executed end to end. The paid report no longer leads with a combined exposure score that read 100% as soon as one route ran.
- On Windows, the audit wordlist (94 million entries, the same list the Linux image ships) is a separate download, checked against the checksum pinned in the build. For an isolated network, run `adscan wordlists install` beforehand or import the file with `adscan wordlists install --from`. rockyou now ships with the build, so cracking works with no internet access; 15.0.0 shipped no wordlist on Windows.
- [PRO] On a paid PRO licence, the size band of an assessment is the enabled identities of the domains the run had in scope and collected, not the whole forest. A domain added to the scope later in the assessment window raises the band, and only the difference is charged.
- [PRO] On a paid PRO or partner licence, an assessment of a domain now counts only once the run has completed the directory collection of that domain. A run that fails or is stopped before that point counts for nothing, and the assessment window starts at the first run that completes the collection. Reruns inside the window stay free. The free trial counts as before.
- In an interactive session an attack route now runs one step at a time, and only a step that will actually run asks first: its card names the relation, the source and the target, what it does and whether it changes the directory and how that is undone. Steps already validated or attempted earlier are skipped with one line, and the question about running a whole route in one go is gone. Unattended runs are unchanged.
- ADscan's website moved to adscan.eu. The cheatsheet, the playbook and the package page show the new address, and every adscanpro.com link already printed keeps working.
- The reports no longer rank fixes by how many attack paths each one closes and no longer ask you to reset krbtgt or rotate the credentials the assessment read. That figure now comes only from a measured remediation plan, and each finding carries its own fix. What ADscan created or changed in the directory is still listed and reverted in the environment changes.
- Messages, help and documentation no longer describe the scan's collection as BloodHound collection: ADscan runs its own graph collection and writes its own attack-graph format.
- [PRO] The Security Assessment Report no longer prints a percentage, a risk band or a conformity verdict per framework. One Frameworks page now gives each framework the count of related measures in each evidence state (with open findings, client evidence required, no findings in the AD checks, not assessed), states that the report is not a certification or a compliance opinion, and points to the AD Control Coverage Report for the evidence by control. Each finding lists its related framework measures, three per framework, and says how many more the AD Control Coverage Report lists.
- [PRO] A paid PRO licence now gives each assessment a 14-day reassessment window: reruns of the same engagement within it stay free. A grant can set its own window, and an engagement already open keeps the window it started with.

### Fixed

- A Kerberos-only constrained delegation (no protocol transition) is now walked with a delegated service name whose ticket the target host can actually read. When an account is allowed to delegate to several names for one host, ADscan uses one that resolves to the host's own account rather than one registered on another account, and it no longer draws a delegation step from a name registered on the delegating account itself. The same rule now covers every step that obtains a service ticket on another account's behalf: constrained delegation with or without protocol transition, resource-based delegation, a relay that ends in resource-based delegation and SPN-jacking. Each of them requests a service name that resolves to the target host's own account, and each presents the ticket it obtained to that host before the step counts as proven: if the host refuses it, the step is reported as not completed, with the status the host returned, and the ticket is not kept for later steps. A DCSync whose sign-in the domain controller refuses is reported as a rejected sign-in with its Kerberos and NT status, and the report no longer says the account lacks replication rights when no replication was requested.
- A step that takes over a user through GenericAll, GenericWrite or ownership no longer stops when Shadow Credentials fails. It now tries the techniques in order: Shadow Credentials, then a Targeted Kerberoast through a temporary SPN that is removed afterwards, then a password reset last, each only when the right grants it and your scan policy allows it. A computer takeover does the same with Shadow Credentials and then resource-based constrained delegation (RBCD) in the same step. A domain controller that does not accept certificate authentication is said so plainly and remembered for the rest of the session, so later steps skip straight to the next technique, and a step that takes nothing over lists why each technique did not complete.
- An over-privileged SQL Server login is now followed through to the domain. A route that reaches sysadmin on a database server continues through command execution on that host, the escalation to SYSTEM and whatever the host's own account can reach, instead of ending at the database server. The escalation to SYSTEM is one step whose remediation says that removing the impersonation privilege from the service account does not close the route on its own, and a route whose SYSTEM step did not run says so rather than reading as validated. An account below sysadmin is drawn into command execution only when its permissions show it can reach it; when they could not be read, the report and the platform say how many accounts were not checked instead of leaving them out silently, and accounts confirmed unable to reach it now count as a verified control in the compliance mapping.
- A route is now proven only with material that route itself produced. A step that could only run with an account or ticket another route obtained keeps its result and names the account that really ran it and the route that credential came from; the route itself reads as partly validated, stays out of every "validated end to end" figure and still counts in remediation. When the sign-in of a route's own account is refused, the step runs once more with such a credential and the report says so. A route that uses the ticket or the credential its own earlier step produced reads as fully executed. A temporary account a step creates to reach the next step of the same route now lasts until that route finishes, instead of being removed too early for the step that needed it.
- The cleanup account you supply is now used only to undo ADscan's changes, even when the assessment recovers its password or hash. ADscan never runs a step, a sweep, a review or an impersonation as it, refuses it as a scan credential, and proves a recovered copy by comparing it with the secret you supplied, never by signing in. The recovered secret is still reported as a finding, and a route that would continue as the account stops there and says why.
- A run that is killed, loses power or runs out of memory no longer leaves an unrecorded change in your directory. ADscan records each change before making it, and never undoes a leftover change on its own: the workspace names them at startup and in the cleanup report, and you review them with `revert_interrupted`. `list` shows, for each one, whether a revert was tried and how it ended, the account ADscan would use now or what is missing, and the command that removes it by hand. `revert` undoes the ones you choose after checking the target domain's controller answers, never retries an account that already failed, and uses a privileged account the workspace holds only with `--allow-privileged`. `check` reads whether a change is still there, and `attest` records one you removed by hand that ADscan cannot read back, reported as not verified.
- A route through an editable Group Policy object that applies to a domain controller now runs on to the domain. On a domain controller the account the policy creates is a domain account in the built-in Administrators group, so the route goes through that group to replication, names the domain controller it ran on, and reads no credentials from it. The policy change is undone as soon as the domain controller applies it, the administrator it created carries the route's next step, and that account is deleted when the route ends, whether it finished, failed or was stopped. A run interrupted before then has the account removed by the next start of the workspace, and the cleanup record lists it with when it was created and deleted.
- The Windows build now runs ADscan's own maintained network stack for SMB, LDAP and Kerberos instead of the public releases of those libraries that were shadowing it, which is what made share access fail with a "query_maximal_access" error on Windows.
- Password cracking no longer misses passwords it should recover. A partial recovery no longer ends the stronger stages for every other hash, the images now apply the strongest rule set instead of a lighter one or none, and a password containing a colon or ending in a space is stored as itself, not in hashcat's hexadecimal form. ADscan ships hashcat 8.0.0, which recovers passwords written in Chinese, Japanese or Korean characters or with the euro sign from NT, NetNTLM and RC4 Kerberos hashes. AES-encrypted AS-REP roasting hashes are now cracked. No cracker could load them before, and the ones saved by earlier versions crack too.
- ESC10 is assessed in real scans, since the domain controllers' certificate binding setting is now read, and the report says when it could not be. Remediation and compliance content is corrected too, including the ESC1 and ESC9 guidance on strong certificate binding, DnsAdmins detection events limited to those Microsoft documents, native validations, runnable commands with real names, DORA quotes that match the Official Journal, Hardened UNC Paths no longer marked conformant without being read, an unconfirmed ESC14 rated High until confirmed, the machine account quota rated Medium when another finding depends on it, and PCI DSS in a QSA's vocabulary.
- [PRO] The Security Assessment Report's attack-path headline, most-exposed accounts and severity split now match the collapsed exposure figures the rest of the report and the free report already show, instead of over-counting from the raw pre-dedup route records.
- After a skipped phase or Finish now, every report section that rests on a phase that did not run or was cut short says so (attack paths, validation, spraying, shares, CVE checks, password hygiene, compliance, the exposure score), and a domain the scan stopped short of is never reported as having held.
- Domain-wide attack paths now start only from accounts people sign in with: a managed service account, a trust account, or a group with only those and computers as members (such as Domain Computers) no longer appears as the origin of a route. These accounts still appear inside routes.
- A domain is marked compromised as soon as ADscan controls an account able to replicate its credentials, even when the credential replication itself is declined by the operator or excluded by the scan policy; the report then states that compromise was proven and the replication was not performed.

### Output format

- [PRO] `adscan license register export` 1.3 (additive). Each usage line gains `count_point`, which says when the line counts: `admission` (the free trial, offline engagement licences, and lines written before 1.3, where it is absent) or `collection` (paid PRO and partner licences). It also gains `collected_at`, the time the run completed the directory collection of the domain. A `collection` line with a null `collected_at` belongs to no engagement, and an engagement opened under `collection` starts its window at `collected_at`.
- `attack_graph.json` and `attack_paths_snapshot.json` (additive, no version change). An entry node of kind `Unauthenticated` can now be stored in the graph, and `reached_via` can read `broadcast_poisoning` besides `null_session` and `guest_session`. The `unauthenticated_domain_breaker` block of `technical_report.json` can carry the same value.
- `attack_paths_snapshot.json` 1.3 (additive). `path_id` names each hop by the graph nodes it connects, so a path keeps its id after one of its steps runs. A path through an edge that carries a collector note also gets a corrected id. The ids an earlier engine gave the same path are listed in the new optional `path_id_aliases`, present only when there is one.
- `environment_changes.json` 1.4 (additive). A change still in place may carry `revert_plan`: who ADscan would revert it as now (`status` `ready` with `account` and `role`, `needs_choice` when only a privileged account the workspace holds can and it is offered in `alternative`, `missing` with what to add, or `manual` when there is no automatic undo), and `last_check`, the last read-only check of whether it is still there (`present`, `absent` or `unknown`). A change found gone is settled with `verification_method` `observed_absent_outside_adscan`; one the operator marked as done carries `operator_attested`.
- `environment_changes.json` 1.5 (additive). `revert_plan` may carry `manual_command`: the native command that removes the change by hand, so a change still in place always shows one even before any revert was tried.
- `environment_changes.json` 1.3 (additive). A change may carry `write_state`: `intent` means ADscan recorded it before touching the environment and the outcome of that write is not yet known (the session ended during it); `applied` means the write happened; absent means applied. A change may also carry `interrupted_run: true` when a session ended before undoing it and a later session settled it or still has to.
- `inventory/*.json` 1.3 (additive). A `User` record's `properties` may carry what the directory sets about where the person works and which language they use, namely `displayname`, `givenname`, `sn`, `country`, `co`, `countrycode`, `l`, `st`, `streetaddress`, `physicaldeliveryofficename`, `postalcode`, `department`, `title`, `company`, `preferredlanguage` and `msexchuserculture`, plus two derived values, `phone_country` and `mail_domain`. Telephone numbers and mail addresses themselves are not kept.
- `inventory/*.json` 1.4 (additive). A `User` record's `properties` may carry `kvno`, the account's key version (`msDS-KeyVersionNumber`), when the directory returns it. It increases only when the account's password changes.
- [PRO] `ledger` adscan.ledger/1 (additive). An item can carry the status `object_removed`, with a matching `object_removed` transition in `events`. It means the run read the object the item acts on as deleted (in the AD Recycle Bin), and nothing about the item was seen to be fixed. Count it apart from `remediated`. An item whose object the run did not find at all keeps its status, with `evaluation_state` `not_reevaluated` and `evaluation_reason` `object_not_seen`.
- [PRO] Kit `manifest.json` (additive, `manifest_version` stays 3). The kit records `language`, and each file records the `language` it rendered in, which can differ when a document is not yet available in the requested language.
- [PRO] `run_plan` adscan.run_plan/1 (additive). `report.language` (`scan` plans) and `deliver.language` take `en`, `es` or `zh-TW`, the language the deliverables render in; a plan that omits it follows the workspace's `report_language` setting, then English. `workspace.overwrite_interactive` records `ci --overwrite-interactive`, and `scan.environment_languages` and `scan.environment_languages_mode` record `ci --environment-languages` and `--environment-languages-mode`, so a saved plan replays them.
- `scan_summary.json` 1.1 (additive). `account_population` gives each domain's enabled-account population as `{"<domain>": {"accounts": N, "managed_service_accounts_excluded": M}}`, keyed by the lower-cased domain name: live, enabled user accounts, with inter-domain trust accounts and managed service accounts left out. It is the count the exposure figures use; a domain whose population could not be read is absent, never zero.
- `scope.json` 1.3 (additive). The engagement scope records a domain list (`asset_scope.domains`): the declarative allow-list of domains a scan may act against. Absent or empty means the domain scope is settled as before, by the scan's target, the trust decision or the policy. A scope that names no domain is byte-identical to a 1.2 file, so existing readers are unaffected.
- `technical_report.json` 2.14 (additive). `resource_coverage` may name the stage `share_content_review`, the review of file contents on network shares (`examined` the shares read whole, `total` every share reviewed), and its `reason` may be `disk_limit`.
- `technical_report.json` 2.15 (additive). `resource_coverage` may name the stage `winrm_content_review` (the review of file contents on a host over Windows Remote Management, counted in hosts) or `mssql_content_review` (the same on a database server), each recorded on the `disk_limit` bound.
- `technical_report.json` 2.16 (additive). A domain's `exposure_kpis` block may carry `validated_accounts`, the number of ordinary (Tier 2) accounts per compromise class whose route ADscan executed end to end (today `domain_breaker` only). A route proven only in part never counts, and the key is absent when the count cannot be stated.
- `technical_report.json` 2.17 (additive). A domain's `cracking_coverage` may carry `language_profile`, the languages the password candidates covered with each one's share, confidence, origin (detected, chosen or both), evidence counts and status, including languages detected but not used.
- `technical_report.json` 2.18 (additive). A domain's `cracking_coverage` may carry `context_attribution`, how many recovered passwords came from candidates built from the organisation's own context, as counts per class (`service`, `site`, `organisation`, `account`, `account_identifier`, `culture`, `operator`, `other`), with `context_statement` wording it. It may also carry `context_accounts_not_reached`, how many accounts the per-account context attack did not reach within the chosen effort, with `context_coverage_statement` wording it. It never names an account, a word or a password. It may also carry `corpus_tiers`, for each extra password-list tier that ran (today `kaonashi`), whether it ran and how many recovered passwords it accounted for, as counts only, with `corpus_tier_statement` wording it and naming the list with its licence.
- `technical_report.json` 2.19 (additive). The `password_hygiene` control evidence may carry `recovered_by_pass`, how many recovered passwords each cracking pass found first (`reuse`, `account_context`, `org_context`, `language`, `generic`, `kaonashi`), the passes that ran, and `unattributed`, so the counts always add up to `recovered_total`. It may also carry `predictable_pattern_count` and `predictable_assessed_total`, how many recovered passwords follow a predictable pattern out of those analysed. Counts only, never an account or a password.
- `technical_report.json` 2.20 (additive). A domain may carry `credential_testing`, what was tried against its passwords per account. It records the offline cracking passes that ran against each account's hash and whether a time budget cut one short (`offline`), the spray categories each account received and the one that recovered it (`spray`), the accounts left out of spraying by reason (`excluded_by_reason`), the candidates the run budget did not reach (`not_run_by_category`) and the lockout margin that applied. At most 200 accounts are named (`accounts`); the rest are counted per outcome in `accounts_not_listed`. Each named account carries `origin.kind`, `this_scan` today. It never holds a password, a guess or a hash. A domain's `cracking_coverage` may also carry `time_capped_accounts`, how many accounts had a recovery pass stop at its time budget without recovering the password; `complete` is then false and `statement` says so.
- `technical_report.json` 2.21 (additive). A domain's `credential_testing` block may carry `earlier_scan`, how many accounts still had the password an earlier scan of the workspace tested (`accounts`, `recovered`, and the latest date `at`). Those accounts are listed with `origin.kind` `earlier_scan` and the date in `origin.at`, in the same `offline` and `spray` shapes as this scan's.
- `technical_report.json` 2.22 (additive). A finding may carry `severity_once_confirmed`, present only while it rests on an inference the client has to confirm. `severity` then holds the grade the evidence supports and `severity_once_confirmed` the grade it takes once confirmed. A finding's `details` may also carry `enables_findings`, the keys of the other findings of the same domain it is a precondition of.
- `technical_report.json` 2.23 (additive). The `password_hygiene` control evidence may carry `latent_disabled`, the disabled accounts kept apart from its figures: `accounts`, the disabled accounts extracted (never krbtgt or the built-in Guest, DefaultAccount and WDAGUtilityAccount); `recovered`, each one whose password was recovered with `account`, `tier`, `last_logon` (a date, or empty) and `last_logon_days`; and `reuse_with_enabled`, each password a disabled account shares with enabled accounts (`disabled_accounts`, `enabled_accounts`, `recovered`, `enabled_segment_counts`). Names and tiers only, never a password or a hash.
- `technical_report.json` 2.24 (additive). In a domain's `credential_testing` block, a recovered account's `offline` entry may carry `source`: `lists` (the list tokens the password was traced to, such as `hashmob`, `kerberoast_pws`, `kaonashi`, `rockyou`, `audit_base`, `recovered`, `context`, `custom`, `locale:<code>` or `licensed:<source>`), `derivation` (`exact`, `variant` or `unknown`) and, for a variant, `rule_classes`, the kinds of change it went through. `offline.by_source` counts every recovered account by list (`attributed`, `published`, `published_exact`, `published_variant`, `by_list`). Never a password, a list word or a rule.
- `technical_report.json` 2.26 (additive). A domain may carry `poisoning_coverage`: the interfaces broadcast poisoning listened on (scanner addresses, networks, seconds listened, answers per protocol), the hosts that broadcast (address, host name when the inventory has it, each requested name with its protocols, count and first and last seen, and the accounts captured from that host with whether each password was recovered), and the interfaces with in-scope AD assets where poisoning did not run.
- `technical_report.json` 2.27 (additive). Each requested name in `poisoning_coverage` also carries `first_seen_frame` and `last_seen_frame`, naming the clock its first and last seen were read from (`target_agreed` or `unverified`).
- `technical_report.json` 2.28 (additive, schema descriptions only). The schema now says which of a finding's two bands is which: `severity` is the catalog baseline, what the technique is worth in any directory, and `adscan_severity` is the finding's rating, the band to count, sort and filter on. No field or value changed; an integrator grouping findings on `severity` should read `adscan_severity` instead, falling back to `severity` only when it is absent.
- [PRO] `technical_report.json` 2.29 (additive). A domain's `scan_policy_coverage` may carry `run_execution` (`mode`, `reason`, `schedule`, `set_by`), the execution mode a scheduled run honoured. `mode` `unattended` means the policy's enabled attack steps ran without an operator approving each one. Such a block's `execution_mode` is then the mode the run obeyed (`unattended`), and the policy's own mode moves to the new `policy_execution_mode`. It sits apart from `policy.digest`, which it never changes.
- `technical_report.json` 2.30 (additive). A domain may carry `mssql_rce_coverage`: how many accounts that can sign in to a SQL Server instance could not be checked for operating-system command execution there (`accounts_not_checked`), on which servers (`hosts`), and why (`reason`, `permissions_not_readable`), with `statement` wording it. No route through those accounts is drawn and none is ruled out. Absent when every account was checked. The new control evidence key `mssql_os_command_execution_restricted` records whether accounts that do not administer a database server can run operating-system commands on it.
- [PRO] `run_plan` adscan.run_plan/1 (additive). The scan config may carry a `run_execution` section (`mode` `unattended` or `attended`, `reason` `scheduled`, `schedule`, `set_by`). With `mode` `unattended`, an `adscan ci` run executes the policy's enabled attack steps without an operator whatever the policy's own mode, and the report says so. It never changes which checks run.
- `technical_report.json` 2.31 (additive). Each entry of a file finding's `secret_locations` (`smb_share_secrets`) may carry `readers`, who can read that file and on what proof, from the share read set (`principals` and `others`, each with `sid`, `label`, `verification` and `method`, plus `source_basis` and `verification_reason`). `source_basis` `scan_account_read` means no read set was measured for that share and `principals` names the account that read the file. The attack step built from the same file carries the same record on `notes.origins[*].readers`.
- `technical_report.json` 2.32 (additive). The `scan_policy_coverage` block may carry `operator_live_changes`, a list of `{check_id, title, by, at}`: the checks the operator turned on during an interactive `adscan start` when a route reached a step the scan policy kept off by default. Absent when nothing was turned on.
- [PRO] `adscan remediation simulate` result adscan.remediation_simulation/1 (additive). `projection.edge_states` lists every distinct baseline edge as `{from_id, to_id, relation, from, to, state}`, where `state` is `open` (a projected route still walks it), `closed` or `reduced` (only a change that raises the bar cuts it). `from_id` and `to_id` are the graph node ids; they are empty when the engine could not resolve the edge.
- `scan_summary.json` 1.2 (additive). A new optional `scan_origin` field records whether a scan ran inside the ADscan platform or from the CLI, so a report rendered in a later process knows where to point the client for their remediation plan.
- [PRO] `technical_report.json` 2.33 (additive). New per-domain `remediation_plan` block, written by PRO and Enterprise scans (a Community scan does not write it): the measured impact of each remediation (routes closed, accounts whose exposure it removes) and the smallest verified set of changes that closes every route to the domain, computed by rebuilding the graph under each fix.
- [PRO] `technical_report.json` 2.34 (additive). The scan-time `remediation_plan` block (written by PRO and Enterprise scans only) is inventory-only: the measured minimum set is generated on demand and ships in a separate `remediation_plan_result` document, so `remediation_plan.minimum_sets` is absent on a report written by this version.
- [Enterprise] `technical_report.json` 2.35 (additive). The per-domain `remediation_plan` block carries a `configure` view: the finding-first instances, methods, and static affects-N counts the Enterprise Remediation configure screen reads.
- [PRO] `deliverables/remediation_plans/<digest>.json` (`adscan.remediation_plan_result/1`, additive). The plan is ordered and read by two levels of reach: `baseline.broad_routes` (open routes that start from Everyone, Authenticated Users, Domain Users or Domain Computers), `baseline.own_route_accounts[]` (`account`, `label`, `tier`, `tier_label`: the non-Tier-0 accounts the other open routes belong to) and `baseline.account_population` (the report's `exposure_kpis.domain_user_count`). A curve step carries `cumulative_broad_routes_remaining`, `cumulative_own_route_accounts`, `own_route_accounts[]` and `reach_unchanged`. `order: alone_measured` now sorts by what each change leaves open alone: broad routes, then accounts with a route of their own, then evidence, then routes. `minimum_set` carries `size_before_pruning`, `pruned_action_ids` and `pruning_builds` (reverse elimination of a verified set), and `quick_reductions[]` lists optional changes outside the set in the contribution shape plus `reach` (`broad_routes_before`, `broad_routes_after`, `own_route_accounts_after[]`, `bar_routes_after`, `was_in_set`). A quick reduction also carries `category: narrows` and, in `reach`, `routes_narrowed`, `routes_closed_alone`, `crosses_tier`, `signals_agree` and `position_after` (its place in the plan's order). `simulation_cache` (`today_route_keys`, `routes`, `selections`) holds, for each change alone and each prefix of the order, the open routes and both reach figures, so a selection the plan measured needs no new build.
- [PRO] `deliverables/remediation_plans/<digest>.json` (`adscan.remediation_plan_result/1`, additive). Exposure is measured on every listing: `baseline.exposure`, `cumulative_exposure` on each curve step, `exposure` on each stored selection and `reach.exposure_before` / `reach.exposure_after` on a narrowing change (over the open routes to the bar, the accounts that can start each route times its evidence weight). The plan is calculated in two orders: `curve` is the set alone, the change that leaves least exposure first; `exposure_order[]` (curve steps, `optional: true` on a narrowing change, null when the plan has none) adds the narrowing changes and ranks by exposure. `default_order` names the one a surface opens on, and `order` may read `exposure_first`. `deliverables/remediation_simulations/<digest>.json` carries `projection.exposure`. The set a scan stamps in `technical_report.json` is no longer pruned by reverse elimination; a generated plan still is.
- [PRO] `deliverables/remediation_plans/<digest>.json` (`adscan.remediation_plan_result/1`, additive, one meaning changed). Exposure is now the sum over open routes of evidence x (1 + log2(accounts that can start the route)), a number with two decimals (`baseline.exposure`, `cumulative_exposure`, `reach.exposure_before` / `exposure_after`, each stored selection and `projection.exposure` of a simulation); it was accounts x evidence. A contribution carries `tier0_entry` (the step it cuts enters Tier 0, by stamped tier), `category` (`closes` or `narrows`, the measured label) and `signals_agree`. Both orders rank by exposure removed alone, the change that enters Tier 0 first when two are within 10%. `posture_score` (`today`, `with_plan`, `findings_discounted`, `reason`) projects the report's posture score with the whole plan. In `technical_report.json`, each instance and object row of the opaque `remediation_plan.configure` block carries `tier0_entry`.
- [PRO] `deliverables/remediation_plans/<digest>.json` (`adscan.remediation_plan_result/1`, additive). A contribution carries `strength`; the document carries `mitigations_applied[]` (the hardening the request named in `mitigation_action_ids`: `action_id`, `lever_id`, `technique`, `strength`, `methods_cut`, `limitation`, `display`), `constraints.accepted[]` (the objects kept as accepted risk, with the client's note), `remaining_routes[].client_reasons` and `accepted_risk.by_constraint[].client_reason`. A curve step carries `revealed_routes_left_open` and `closes_watched`, and `baseline.unassessed_routes[]` names each route counted in `unassessed_bar_routes` (`route`, `step_label`, `object_label`, `closed_at`). Corrected: `marginal_bar_routes_closed` and `marginal_bar_routes_revealed` are counted against the previous measured point, so `cumulative_routes_remaining(n) = cumulative_routes_remaining(n-1) - marginal_bar_routes_closed(n) + marginal_bar_routes_revealed(n)` from `baseline.bar_routes`; before, a route a step brought into view and a later step closed was in neither figure.
- [PRO] `deliverables/remediation_plans/<digest>.json` remediation_plan_result/1 (additive). A curve step may carry `cumulative_bar_routes_revealed`, `marginal_bar_routes_closed` and `marginal_bar_routes_revealed`, and a contribution may carry `acts_on` (the certification authority a change is made on). `baseline.bar_routes` counts open routes only, and `cumulative_routes_remaining` can rise at a step that reveals routes.
- [PRO] `deliverables/remediation_simulations/<digest>.json` (`adscan.remediation_simulation/1`, additive). `projection` carries `bar_route_views[]` (the open routes to the bar, named), `broad_routes` and `own_route_accounts[]`: the two levels of reach under the selection, in the plan result's shape.
- `policy_matrix.json` 1.1 (additive). A new optional `comparison` block holds the scan-policy comparison table (directory changes, steps that need a cleanup account, password attempts, other systems made to authenticate to the scanner, pace, who decides each attack step) for each built-in policy, each cell a value, a note and a tone.
- [PRO] `deliverables/remediation_plans/<digest>.json` remediation_plan_result/1 (additive). New `remaining_routes` and `remaining_route_count` (each route left open with its reason: `client_decision`, `no_lever`, `inherent` or `not_planned`), `baseline.exposure_bar_routes` and `baseline.unassessed_bar_routes` (the report's open-routes figure and the routes mapped but not run; they add up to `bar_routes`), `constraints.released`, `contributions[].display` and `contributions[].remediation` (the change in client words and the finding's remediation with commands filled), a `label` on `refused[]` and `accepted_risk.by_constraint[]`, and the `set` values `incomplete` and `stopped`. Routes gain `source_label` and `target_label` and their steps `action_label`, `from_label` and `to_label` (the names a client reads); `source`, `target`, `from`, `to` and `action` keep their value and stay the fields to join on. `contributions[].display` also carries `objects`, `trustees` and `vuln_key`, and `contributions[].remediations` holds one filled runbook per object.
- [PRO] `deliverables/remediation_simulations/<digest>.json` remediation_simulation/1 (additive). New `baseline.bar_routes`, `baseline.exposure_bar_routes`, `baseline.unassessed_bar_routes`, `projection.bar_routes`, `refused[].label`, `source_label` and `target_label` on routes, `action_label`, `from_label` and `to_label` on route steps, and `relation_label`, `from_label`, `to_label` and `action_labels` on `earliest_cuttable_points[]`. Existing fields keep their value. `technical_report.json` gains `remediation_plan.configure.findings[].method.default_lever_id` inside an opaque block.
- [PRO] `scan_summary.json` 1.3 (additive). New optional `operator_finish` (`requested_by`, `source`), present only when the operator finished the scan early with Finish now: the phases left were not run and the report covers what was found.
- `technical_report.json` 2.36 (additive). A domain's `scan_policy_coverage` may carry `cleanup_dependent`, the steps the policy left out at their default state for want of a cleanup account, each with `cause` (`no_cleanup_account`, `right_not_confirmed`, `not_yet_confirmed`), `reason` and the revert rights it needs, plus the ways to proceed, and `excluded_relation_causes`, which excluded relations are off for that reason. Each matching `excluded` row gains `cleanup_cause` and `cleanup_reason`.
- `technical_report.json` 2.37 (additive). A domain's `scan_policy_coverage` may carry `routes_by_operator_decision`, `{declined, no_answer, timeout_seconds}`: how many mapped routes an attended run left unexecuted because an operator declined them or because the approval request got no answer, with the longest wait. Absent when neither happened.
- [PRO] `technical_report.json` 2.38 (additive). A domain's `remediation_plan.baseline` carries `bar_routes`, the open routes that reach the domain object. The opaque `remediation_plan.configure` block is now built from those routes only and carries `bar_routes`, `scan_id`, `stamped_at`, `open_finding_count`, `off_bar_finding_count` and `off_bar_finding_keys`; each finding carries `objects[]` (one row per object a method acts on: `entity`, `nested`, `closes[]`, `mitigations[]`, `recommended_lever_id`, `covered_by[]`), `object_count`, `object_noun`, `mitigation_only` and `short_description`; an instance carries `mitigations[]`; a `domain_wide` entry carries `change_id`, `strength`, `removes_count`, `partial_count` and `affected[]`.
- [PRO] `technical_report.json` (additive, inside the opaque `remediation_plan.configure` block). A finding carries `vuln_key` and `relations`; an instance is one step and carries `instance_key` (its durable step id, also in `node_id`), `relation`, `step_label`, `source`, `target`, `methods[]` (per method: `action_id`, the `objects` it acts on and the `trustees` whose grant it removes, as the finding lists them) and `gaps[]`. `scope` is now `instance`, and `affects_objects` counts the objects a method lists.
- [PRO] `technical_report.json` per-domain `compliance` block (opaque, its own `schema_version` stays 1). Each framework loses `score` and `certification_impact_text`; its `scorecard` loses `compliance_score`, `certification_risk` and the `gauge_*` fields and gains `evidence_counts` (`related_measures`, `open_findings`, `client_evidence`, `no_findings`, `not_assessed`); each `domain_breakdown` row loses `ratio` and the `bar_*_pct` fields and gains `evidence_counts`; each requirement gains `evidence_state`; `audit_regime` keeps only `regime`.
- [PRO] `control_evidence.json` 1.0 (new). The export by control ID written into the deliverable kit and served by the web console. Per framework and measure it carries the evidence state, the related checks with date and result and the stable finding IDs, then the corrective action plan per finding (owner and target date are client fields), the scope and the engine version; schema `adscan.control_evidence/1`. Two CSV companions, `control_evidence.csv` and `corrective_plan.csv`, carry the same data flat.
- [PRO] `deliverables/remediation_plans/<digest>.json` (`adscan.remediation_plan_result/1`, additive). Account-routes are measured on every listing: `baseline.account_routes`, `cumulative_account_routes` on each curve step, `account_routes` on each stored selection and `reach.account_routes_after` on a narrowing change. Each open route to the bar counts once per account that can start it; a row removed the previous point minus this one, negative when it brings routes into view. `deliverables/remediation_simulations/<digest>.json` carries `projection.account_routes`.
- [PRO] `deliverables/remediation_plans/<digest>.json` (`adscan.remediation_plan_result/1`, additive). `category` may read `lowers` on a contribution or a quick reduction, with `lowers` (`routes`, `hosts`): the routes the change takes out of the bar come back from the same origin, stopping on a Tier 0 host. `tier0_access` (`today`, `with_plan`, `hosts`, `example`) counts the open routes that reach a Tier 0 host without reaching the domain; they are outside the plan. Between changes that cover as many routes the solver now prefers the one on the step where the route first touches Tier 0.
- [PRO] `deliverables/<stamp>-manifest.json` and `deliverables/manifest.json` manifest_version 4 (additive). Each `files` and `extras` entry gains `sha256`, the manifest gains `zip_sha256` and `integrity` (`manifest`, `algorithm`, `signature`: `unsigned`). The kit ZIP gains `kit-integrity.json` (`adscan.kit_integrity/1`, schema `kit_integrity.v1.json`) and `SHA256SUMS.txt`.
- `technical_report.json` 2.39 (additive). Each domain entry may carry `forest_dns_name`, the DNS name of the forest root it belongs to, when the engine recorded it; absent when the forest is unknown.
- [PRO] `control_evidence.json` 1.1 (additive). `scope.domains` lists only the domains the assessment enumerated, and the new `scope.discovered_domains` lists the trust partners it found but did not assess, so a GRC import never records an untested domain as assessed. A measure in the `not_assessed` state now leaves `assessed_at` null instead of carrying the assessment date.
- [PRO] `control_evidence.json` 1.2 (additive). A measure's related checks can now carry the result `finding_pending_confirmation`, a finding graded on an inference that awaits your confirmation. Its stable ID is listed in the measure's `finding_ids`, so every finding the report relates to a measure appears in the export.
- [PRO] `control_evidence.json` 1.3 (additive). For ENS, NIS2 and DORA each framework now lists its whole transcribed universe in `universe` (every Anexo II measure, every point of Article 21(2), every DORA requirement an identity and directory assessment can evidence) with its evidence state and whether a check reaches it, and `evidence_counts` adds `universe_total` and `universe_not_assessed`.
- `environment_changes.json` 1.6 (additive). A change whose revert is scheduled for the end of the run may carry `revert_scheduled_by`, the role that will undo it (`cleanup_account` or `privileged_account`), never an account name. It is removed with `revert_scheduled`.
- `technical_report.json` 2.40 (additive). In `scan_policy_coverage`, `routes_by_operator_decision` may carry `questions`: `{step_approval, route_choice, unknown}`, how many of the unanswered routes lapsed on each kind of question.
- [PRO] `technical_report.json` 2.41 (additive). The scan-time `remediation_plan` block of PRO and Enterprise scans no longer carries `coverage`, and its `basis` reads `inventory`: a scan no longer measures what each fix closes. A plan generated on demand measures it and writes its own `remediation_plan_result` document.
- `attack_graph.json` 2.2 (additive). An AD CS escalation edge's `notes` carry `adcs_instances`: one entry per certificate template on each authority that publishes it, or per authority for an authority escalation. An executed edge also records the authority the run went through in `ca_used_for_run` and `ca_host_used_for_run`.
- `technical_report.json` 2.42 (additive). The templates and authorities of an AD CS finding's affected assets carry `adcs_state` and `adcs_state_label`: their state as an instance of the step (executed, confirmed by configuration, not verified and so on). The finding's `attack_graph_edges[*].notes` carry the same instance fields as `attack_graph.json` 2.2.
- `technical_report.json` 2.43 (additive). `scan_policy_coverage.revert_permission` may carry `explicit_unrevertable`: the check ids the policy turned on although no account known before the scan can undo their change.
- [PRO] `technical_report.json` 2.44 (value corrected in an opaque block). In `compliance.frameworks.<framework>.scorecard`, `verified_clear_controls` now counts the measures with no findings in the AD checks, the same figure as `evidence_counts.no_findings`, and `verified_clear_codes` lists their citations. Before 2.44 they counted the coverage checks that came back clear under the framework's codes, which matched no figure the report or the platform shows.
- `environment_changes.json` 1.7 (additive). New top-level `withdrawn_change_ids`: the ids of changes registered before their write and withdrawn because the write never applied. Drop any record of these ids you hold; a change merely absent from `changes` is not withdrawn.
- `technical_report.json` 2.45 (additive). `scan_policy_coverage` may carry `operator_decided_steps`, one row per attack step an operator decision kept from running, with its own reason (declined, with who and when, or awaiting approval, with the wait that lapsed) and `over_several_routes` when the decision was one answer for every route left. It covers steps on routes outside the domain-compromise listing, which `routes_by_operator_decision` does not count.
- `technical_report.json` 2.46 (additive). A domain's `resource_coverage` may name the stage `share_content_analysis`: the analysis of the files the review of network shares copied stopped within the available memory, with `examined` the files analysed and `total` the files it had in front of it, counted in `files`.
- `scan_summary.json` 1.4 (additive). New `scan_entry` (`authenticated`, `unauthenticated` or null) says how the scan started, and new `time_to_compromise_by_start` gives the time to proven domain compromise of each starting position the run proved: `supplied_account` (from scan start) and `network_position` (from the network with no account, with `via: broadcast_poisoning` when an authenticated scan also proved the route by answering broadcast name lookups). Each figure has its own clock.
- [PRO] `technical_report.json` 2.47 (additive). `remediation_plan.baseline` adds two integer fields, `exposure_bar_routes` and `unassessed_bar_routes`. `exposure_bar_routes` counts open routes to the domain object that the report includes as exposure (`exposure_total`). `unassessed_bar_routes` counts open routes to the domain that pass through a step ADscan mapped but did not run itself. `bar_routes` equals `exposure_bar_routes` plus `unassessed_bar_routes`.
- [PRO] The remediation plan result (`adscan.remediation_plan_result/1`, additive) now includes per-change counts for routes to domain compromise. Each change carries `cumulative_exposure_bar_routes_remaining` for remaining routes, `marginal_exposure_bar_routes_closed` for closed routes, and `marginal_exposure_bar_routes_revealed` for routes brought into view. The result also carries `remaining_exposure_route_count` for the whole plan.

## [15.0.0] - 2026-11-16

### Added
- You can now scope an engagement by host and account as well as by domain. `adscan ci` and `adscan start` take `--scope-allow` and `--scope-deny` (IPs, CIDRs, ranges, host names, SIDs, DNs, `DOMAIN\name`, UPNs) and `--scope-allow-file` / `--scope-deny-file`, and deny always wins. A mistake in the list stops the run before anything is sent, naming the file and the line. Domain controllers an allow list does not name are used for directory reads only, unless you pass `--scope-dc-access full`. The scope holds from the first packet, the unauthenticated guest and null-session checks included, and every host is asked about again right before it is contacted. It stays in the workspace for later runs, and the `scope` command in the shell shows it, changes it (asking before it widens) and explains why a given host is in or out. Both reports list what the scope kept out and, separately, what ADscan could not confirm as in scope and left alone. The Enterprise platform sets the same scope per workspace.
- Ctrl+C during a scan, or while any shell command runs, now opens a menu instead of closing ADscan. You can stop the current step and keep what it found, skip the rest of the phase, stop the scan, or keep going. Port scans, user enumeration, the SMB host sweep, post-compromise access checks and bulk credential dumps all stop this way. A stopped step reports a partial result, and hosts it did not reach are reported as not checked, never as having no access. Both reports name every step or phase the operator cut short, and `adscan ci` stops cleanly on the first Ctrl+C and exits 3.
- A stopped scan can be resumed. Reopening a workspace offers to resume a phase that was cut short, by you or by a memory stop, and reruns only that phase. Running `adscan ci` again on a stopped scan resumes it, says where it stopped and skips the hosts and phases already finished. Over a finished scan, with a different account or after the engagement scope changed, `ci` starts clean and says so. The resume offer names a changed scope before you choose, and a resumed scan holds every contact and step to the current scope.
- New `adscan license` command for ADscan PRO, and PRO now installs with `adscan install --license-file` and your key file. The licence picks the edition and the image downloads from ADscan's own registry, with no GitHub account and no `docker login`. Run `adscan license activate` once with the key from your onboarding email; every launch then verifies the licence stored on your machine, and an online launch also checks in with the licence server, waiting two seconds at most. The check-in sends the installation and licence identifiers and the engine version, never scan data. `status` shows when your contract ends, with reminders from 30 days out; `check` finds what stops a machine from reaching the server (the proxy, DNS, port 443, TLS inspection or a wrong clock); `deactivate` releases the seat, keeping the queue when the server cannot be reached. A machine with no route to ADscan activates and refreshes through a file, with `--relay-out` and `adscan license relay import`. The free CLI stays free and source-available under BSL 1.1 and needs no licence.
- `adscan recheck` re-verifies much more without a new scan, always read-only. It now covers AD CS findings (ESC1 to ESC9, ESC11, ESC13 and ESC15, without requesting a certificate), delegated rights over objects, LAPS and gMSA password reads, DCSync rights, and the signing, channel binding, NTLM, LDAPS and Kerberos RC4 settings of the domain controller. `-u/--username` and `-p/--password` re-check with an account of your choosing, used for that run only and never stored, and `--path` takes the attack-path id each report now prints. Anything it cannot read stays "not re-checked" with the reason, never fixed, and an AD CS check decided from a value on the CA host names the read the account could not obtain. `adscan recheck --json` and `adscan engagement --json` write only the JSON document to stdout.
- An audit report can carry no compliance mapping when the organisation follows none of the six frameworks ADscan maps: pass `--frameworks none` or tick None, and the report says that no framework applies, by the assessor's decision. The framework is asked for up front, and leaving it blank is still refused. The compliance annex also reads segregation of duties on each AD CS certification authority: a CA that enforces role separation evidences ISO 27001 A.5.3, ENS op.acc.3, DORA Art. 9(4)(c) and NIS2 Art. 21(2)(i), and one that does not, while an account outside the built-in administration groups holds both CA Administrator and Certificate Manager, is a non-conformity naming that account.
- ADscan shows what your cleanup account can undo before it changes anything, as a checklist per forest, domain and certification authority in scope, printed by `cleanup_credential check`, `adscan ci` and `adscan start` and stated in the report. With a cleanup account supplied, the Audit policy runs the AD CS techniques on each CA where ADscan confirmed, read-only, that the account can revoke the certificate there, and skips them on any other CA.
- Both reports say when a scan did not run under the scan policy agreed with the client, naming both policies and their digests. The agreed policy is set per workspace on the Enterprise platform, or in a scan config as `agreed_policy`.
- A PRO trial key has to be activated within 14 days of being issued, and the free evaluation covers one domain. Past that date `adscan license activate` names the day the key had to be used by, tells you to ask for a new one, and exits 78. Once you have activated the licence, or downloaded PRO with it, the date no longer applies and you keep adding and moving machines. A second domain under a trial is refused when ADscan registers it, with a message that says how to ask for more, and the domain already registered keeps working.

### Changed
- ADscan PRO now requires an activated licence. From 15.0.0 the PRO image starts no new assessment on a machine that has not activated one. Your activation key arrives by email. Run `adscan update`, then `adscan license activate` once and paste the key. Without a licence, `adscan start`, `adscan ci`, `adscan execute` and `adscan recheck` stop with a message that names this fix, and `adscan ci` exits 78. Your workspaces and reports are untouched, and `adscan deliver` renders them without a licence. The 14.0.0 PRO image keeps working if you pin it, until that build expires on 10 December 2026. The free CLI needs no licence.
- A PRO image no longer stops working 30 days after it was built. Your licence decides how long PRO runs, and each release image carries a two-year limit of its own, so a version you pin keeps working for as long as your licence does within those two years. PRO images are published on ADscan's own registry, and the copies on Docker Hub and GHCR stop receiving new versions after a transition period.
- Every PRO licence registers the domains it assesses, the free trial included, and `--offline` no longer turns that off. A domain is sent as a code derived from your licence key with a size band for its number of accounts, never its name or any client data. A partner licence also sends, for each run, how many accounts, computers, domain controllers and certificate authorities it counted, so the partner and ADscan compare the same usage figures. Other licences send the band only and keep the counts in their own `adscan license register export`. A new domain is never refused on its first scan, and when ADscan cannot be reached it keeps working for its grace period, 7 days unless your agreement says otherwise.
- Telemetry now identifies each install by a random installation ID created on first run, instead of an ID derived from the machine. On a machine with a PRO licence, every telemetry event, the sanitized terminal output included, also carries the licence's id, the seat id and the label we gave the licence, so we can find a failed run and help you without asking for logs. It never carries a name or an email address, and domains, hostnames, IP addresses, users and credentials are still pseudonymized or removed before anything leaves your machine. Linking telemetry to a licence holder is processing of personal data and we treat it that way. `adscan license activate` states what PRO sends, `set telemetry off global`, `--no-telemetry` or `ADSCAN_TELEMETRY=0` turn telemetry off, and the licence keeps working with it off.
- The attack graph now lives in a store inside the workspace, and `attack_graph.json` is an export of it. Each host's results are saved as they arrive, so saving costs the same on the thousandth host as on the first and a stopped scan resumes from the last host saved. The exported file of a large directory is a fraction of its former size.
- A directory too large for the machine's memory now ends with a declared gap instead of a crash, and needs far less memory to begin with. Collection, graph building, attack-path discovery and report rendering each stop before the system would kill the scan and keep what they finished. The terminal says what stopped, the memory ADscan reached against its limit, how to give it more where it is running, and the next step, which is to reopen the workspace and choose Resume. Both reports and the Enterprise platform state which part was not evaluated, and `adscan ci` exits 3. The scan, its summary and the report stages no longer each recompute the attack routes, since the first computation is reused: discovery on a directory of 275,000 relationships peaks at 0.7 GB where it took 1.2 GB, and ranking choke points on a directory of 58,000 objects and 900,000 relationships takes seconds where it ran for more than two hours without finishing. A small directory where a few groups control most accounts, which used to stop with no routes, now gets a declared sample of routes in a few seconds. The supported minimum is 1 GB of free memory, and the launcher refuses to start below it unless you pass `--allow-low-memory`.
- Every attack step now says why it did not run or did not complete, in both reports and on the Enterprise platform, in plain words such as a host that did not answer, a credential the target refused or a hash captured and not cracked. A step behind one your scan policy excludes reads as depending on that step, a step behind one that did not complete says so, and a step of an attended run that no operator was asked about reads as awaiting approval. When the scan could not establish the cause it says so, and it never credits a defensive product. Until now many such steps carried no reason at all.
- The reports now say what each figure counts. The rotation action lists the accounts ADscan holds a usable credential for and says that krbtgt is handled by its own reset, while the password recovery figures count every account whose hash was extracted and tested; the two differ on most assessments and used to be worded alike. A path ADscan did not walk end to end reads "Domain Compromise Reachable", and only a route executed to its end keeps the past tense. The DA paths figure and the routes called validated end to end count only routes walked to full domain compromise, the Critical and High counts on the end-of-run card match the recap and the report, and unattended runs consider every listed route for execution, past the 20 the panel shows.
- The terminal now reads cleanly at 80 columns. The attack-path table, the trust matrix and the choke-point list print every route and domain name in full and move low-priority columns under the route when the window is narrow. Accounts, groups and hosts are named the way the reports name them, `jon.snow` where the terminal used to print `JON.SNOW@NORTH.SEVENKINGDOMS.LOCAL`, and attack steps keep their technical names. CVE findings show their public CVE id and no CVSS number, so a check that is not a CVE no longer carries a score.
- A Group Policy object is now named by the display name it has in Group Policy Management, followed by the first characters of its GUID, as in "Default Domain Policy (31B2F340)", instead of by its bare GUID. This holds in attack steps, attack-path tables, both reports and the Enterprise platform. Remediation and verification commands still point at the object's own distinguished name.
- The Security Assessment Report now opens with a "Do this week" list, the credential custody actions first and then the first three fixes, each with its page. It prints at full size where it used to be shrunk to 87 percent, explains each attack technique once, gathers the commands that reproduce an attack by hand in a new Appendix R, and prints the fix command and its check on each Critical or High finding.
- Every report now renders without an outbound connection, and in the typography it was designed in. The typefaces ship with ADscan instead of loading from Google Fonts and the PDF renderer refuses any request that would leave the machine, so an air-gapped render reads the same as an online one. Commands print as the console they run in, a Windows window for PowerShell and SQL Server, a Linux terminal for shell commands and the ADscan prompt for ADscan's own verbs, and copying one out of the PDF gives you the command alone. A long domain or client name no longer runs off the edge of the cover.
- Planting NTLMv2 capture bait on writable shares now begins with one checklist of the writable hosts instead of a separate prompt for each host, and the hosts you pick are planted without being asked again. On an audit nothing is pre-selected, since the bait leaves a file on the share, so you opt in by choosing hosts; in a lab every host is pre-selected.

### Fixed
- The end-of-scan Audit Summary no longer reports a clean posture when findings exist. It now lists the hygiene findings the scan recorded, says plainly when the collector finished and found none, and says when there is no reading at all instead of calling that clean.
- The file reviews no longer exhaust memory on an estate with large file servers, database servers or hosts, which used to end the scan. Network shares, SQL Server drives and hosts reviewed over WinRM are each read in small replies, filtered to the file types the review reads, and only the files it can read are kept, so memory no longer grows with the number of files. Every share is still listed in full, whatever the folder and however deep, and every drive is still searched whole. When a listing reaches its bound, runs out of time or ends on an error, the review continues on the files kept and both the report and the platform state how much was covered: how many shares were listed in full, how many files were listed, and that the rest was not evaluated. A listing that ran out of time used to be dropped or counted as complete, and reading a large file back from a SQL Server used to grow memory with the square of its size.
- Deleted accounts are no longer counted as users. A scan that reached Domain Admin also read the directory's Deleted Objects container, and the accounts in it were counted as ordinary users holding a path to compromise, so the headline could read 11 of 11 on a directory with 9 such users. A deleted account is now left out of every user, computer and group count, belongs to no group and starts no attack path. The right to restore one is still reported.
- A result that could look clean is now declared instead. A domain controller that stops answering partway through a scan has its checks recorded as not evaluated, the terminal no longer says the host appears clean, `adscan ci` exits 3, and `coverage.json` and `technical_report.json` name the phase that did not finish; a later run that reaches it again closes the gap. A certification authority that refuses its permissions to a low-privileged account gets one calm line and an incomplete CA-administration check, and is given up on after 90 seconds. An SMB sub-collection you deselect appears as not collected, chosen by the operator. A scan that stops in preflight no longer closes with every phase ticked and a Loot Summary, and an incomplete run ends by saying that what it collected is in the workspace, marked incomplete.
- Guest SMB sessions work again. Since 14.0.0, RID cycling and share enumeration as guest were never sent. A guest probe now uses a name unique to the engagement (`adscan-` and eight random characters) that is first confirmed absent from your directory, so it can never count as a failed sign-in on one of your accounts, and the share view shows which identity each session used. Every sign-in of the share credential search is decided by the account-lockout protection before any tool starts, and a sign-in it withholds ends the search instead of falling back to a tool that signed in as the built-in Guest account. Password spraying no longer guesses against the cleanup account you supplied, and a blank-password spray that finds Guest accepting an empty password reports it as guest access rather than storing a domain credential. Both reports declare any host guest access was never asked of.
- A change left in place by a scan that was killed is now undone by the next run of the same workspace. A resumed scan retries it with the cleanup account first, as it would a change of its own, and lists it for manual cleanup only when no account can undo it or the attempt fails, with that reason. It used to mark the change for manual cleanup without trying. This covers an `xp_cmdshell` enable on a SQL Server, whose manual instruction now restores both settings it changed, `xp_cmdshell` and `show advanced options`, to the values recorded before the change.
- Kerberos over TCP no longer fails for an account whose reply from the domain controller arrives in two parts with the last one to four bytes in the second. Every sign-in as that account to that service used to fail with an "Insufficient data" error, which could stop an AD CS enrollment or a registry read on the CA host. If a reply does arrive cut short or unreadable, ADscan now says so in those words instead of reporting a generic failure.
- An unattended run executes a route again when its first runnable step is one the session can start, whatever technique that step is. Since routes are drawn through to the domain, a route that began with a Backup Operators escalation, a local credential read, a scheduled task or a SQL Server step was listed as needing a credential and skipped, because it was judged on a later step whose account is only controlled once the earlier steps succeed. The host clock is also synchronised with the domain controller before the post-compromise Kerberos steps instead of being skipped, a domain you have already compromised is treated as authenticated by Kerberos roasting, password cracking and SMB spidering, and the phase no longer prints "bound to a different event loop".
- A Kerberoasting or AS-REP roasting finding now states how many accounts are exposed to offline password recovery and, apart from that, how many passwords were recovered and for which accounts. It used to list every exposed account and then say they were recovered offline, even when one ticket out of three was cracked or none was.
- A Start here row no longer contradicts its own figures. A fix whose routes start from an ordinary user account, or from a group that account belongs to, now counts that user. It used to read that no ordinary user runs through the technique and that its paths start from computer or group footholds, with the executed count in the place of the paths it closes. Where a fix's paths start is now read from the paths themselves, in both reports and on the Enterprise platform.
- A group you created is now written as your directory writes it wherever an attack route names it. The Security Assessment Report, the Playbook, the free report and the terminal panels used to write a group such as `CastelblackAdmins` in lower case in the route section while the remediation steps kept its real casing. Only user and computer account names are typed in lower case.
- Telemetry now pseudonymizes every directory object an attack step or a scan-policy line names, a Group Policy object's GUID and display name included, while your terminal still shows them in full. Windows constants such as well-known SIDs and the two default GPOs stay readable, because they identify no organisation. `workspace purge-secrets` also redacts the previous graph export that a stopped build sets aside, so a purged workspace keeps no recovered password, hash or key in any graph file. The telemetry off command shown at install and activation now names the machine-wide form, `set telemetry off global`.
- `--offline` now also stops Windows tool downloads. The RODC step used to fetch its credential extractor from GitHub even in offline mode. It now uses only a cached or bundled copy, and when none is there it skips the step and records it as incomplete coverage.
- The AD CS ESC8 and ESC11 relays, and the other coerce-and-relay steps, now run while background poisoning is active instead of being skipped because port 445 was taken. Capture and relay share the port, so the host the relay coerced is relayed and anyone else who authenticates is still captured.
- Three components that an edition's build was missing now ship in it, so the step that needs them is no longer skipped for a library it cannot find: the IPv6 libraries the DHCPv6 step of the name-resolution technique needs, in the PRO build, and the KeePass and Group Policy Preferences readers, in the Windows build. Each already shipped in the other editions.
- Ticking a family in the `policy create` and `policy edit` editor now turns every check in it on, and the editor shows how many checks of each family run before and after your choice. The editor, `policy use`, `policy show` and `policy list` print the same attack-step total for one policy, where they used to disagree.
- Progress and the time remaining on the port scan and the SMB host collection are now accurate on a large directory of mostly offline hosts. The directory read and the graph save show a live panel with the elapsed time, so a long collection no longer looks frozen.
- A new `adscan ci` scan of an existing workspace keeps its engagement history. It used to clear the whole workspace and open a new engagement, so the earlier runs, their rechecks and the reports already delivered from it were gone, and every finding read as new. Only the previous scan's results are replaced now.
- A later scan with an account that sees less no longer marks findings as fixed when it could not read what they are graded from. Host registry settings that need a local administrator, SMBv1 on a host that gave no clear answer, share permissions the account could not read and CA permissions the authority refused now leave the finding or step "not re-checked" in the engagement history and on the Enterprise platform, and the history names the read that was missing.
- A cleanup instruction is no longer left for a change that was never made. When an AD CS escalation step's write to the directory failed outright, because the account or object it targeted no longer existed, the change was recorded before the write and then listed for manual cleanup, telling you to undo something that was never written. A write that fails this way now leaves no record.

### Removed
- The PRO partner-tag prompt is gone. A PRO install takes its identity from its licence, so there is nothing to type on the first run, and `adscan ci` no longer refuses to start without a tag. `--partner-tag` and `ADSCAN_PARTNER_TAG` are still accepted and ignored, so existing scripts keep working.
- The dark report theme and the standalone checklist deliverable are retired. Scripts that pass `--theme dark` or `premium_dark`, or set `ADSCAN_PDF_THEME=premium_dark`, keep working and get the corporate_light theme, and `--only checklist` renders the Security Assessment Report. Each prints one line saying so.

### Output format
- Integrators get a published, versioned contract for the files a scan writes. Each file family has a JSON Schema in `adscan_core/engagement/schemas/`, named after the file and its major version (`technical_report.v2.json`), and each file states the format version it was written in. A minor version only adds fields you can ignore. A major version comes with a new schema file, and the previous one stays available for two minor engine releases or 90 days, whichever is longer. This is the first release to publish these versions, so each line below gives, in brackets, the minor that introduced a field.
- `attack_graph.json` 2.1 (breaking at 2.0, then additive). Edges no longer carry a `knowledge` object: the description, remediation and verification text of each technique is written once per relation under `technique_knowledge` at the root, keyed by the relation name, with a `#tier0_direct` variant for edges whose source is already Tier 0. The root may carry `collection.stages`, which says which collection stages ran, stopped or were skipped. A domain controller of a trusted domain found through a pivot now carries its role in the file (`properties.primaryGroupID` 516), and its domain gets a Domain node marked `properties.synthesized_from` = `trusted_domain_inventory`. When a build is stopped after the directory data moved on, the previous file gets a root `export_state` (`current` false, with the `stage`, `reason` and time of the stop), so it is never read as the current graph, and the next full export removes it; a file from an older engine that cannot be marked this way is renamed to `attack_graph.previous.json`. A node of kind GPO is labelled with its display name and the first 8 characters of its policy GUID, `Default Domain Policy (31B2F340)`, or the full GUID when two GPOs would share that label, and carries `gpo_guid` (upper case, no braces) and `displayname` in `properties`; one whose display name could not be read keeps its GUID label. Each CVE finding carries its CVSS v3 vector next to the score, in `evidence.extra.cvss_vector` (2.1). Files in format 1.x stay readable for two minor engine releases or 90 days, whichever is longer, and during that window `ADSCAN_ATTACK_GRAPH_FORMAT=1` writes 1.2 with the per-edge blocks, which makes the file much larger on a big directory.
- `attack_paths_snapshot.json` 1.2 (additive). Each path carries `path_id` (1.1), the 64-character route fingerprint that stays stable across runs. The report prints its first 12 characters, the Enterprise platform keys its attack-path records on it, and `adscan recheck --path` takes any unambiguous prefix of 8 or more. The existing `id` field is a token local to one listing. A step whose endpoint is a GPO carries `source_gpo_guid` or `target_gpo_guid` in its details (1.2), next to `source_dn` and `target_dn`.
- `technical_report.json` 2.13 (additive). Every new block is optional and absent when it does not apply, and each coverage block carries `statement`, the sentence the report prints. A finding that merges several producers of one weakness declares `alias_keys` (2.1). `scan_policy_coverage` may carry `agreed_policy` with `name`, `revision`, `digest`, `matches` and a `reason` when it does not match (2.2). A top-level `compliance_decision` records the framework answer, `frameworks` with its keys or `none`, and a missing block means nobody chose (2.3). Each domain may carry `operator_stop_coverage`, the steps and phases the operator stopped (2.4). A run under a PRO licence carries `licence` with `license_id`, `grant_id`, `installation_id`, `edition` and `partner_tag` (2.5). Each domain may carry `resource_coverage`, the stages that stopped for lack of memory (`collection`, `graph_build`, `graph_export`, `attack_paths`, `chokepoint_analysis`, `report` or `unknown`) with `unit`, `examined`, `total` and `reason` (2.6), and a stage entry may carry `run_id` (2.7). Each domain may carry `guest_access_coverage`, the hosts guest SMB access was never asked of (2.8). A run with an asset scope carries a top-level `asset_scope` summary, each in-scope domain may carry `asset_scope_coverage` with two separate populations, `excluded` and `unconfirmed`, of at most 200 named items each with exact counts, and `host_enrichment_coverage` may carry the `reason` `deselected` with a `deselected_parts` list (2.9). `asset_scope_coverage` may carry `entry_outcomes`, what became of each scope entry as the client wrote it (2.10). A domain's `assessment` block may carry `complete` set to false and `incomplete_phases`, one entry per phase that ran but did not finish (`phase_id`, `title`, `reasons`, `detail`), where a reason starting `target_unreachable` means the domain controller stopped answering during that phase (2.11). `resource_coverage` may name two more stages, `mssql_post_auth` and `mssql_file_review`, and its `reason` may be `listing_limit`, a file listing on a database server that stopped at its fixed bound with `examined` the files listed (2.12). It may also name `winrm_post_auth` and `winrm_file_review`, the same two for a host reviewed over WinRM, and `share_mapping` and `share_file_listing`, the file review of network shares stopped for memory and shares whose file listing was cut short (`examined` the shares listed whole, `total` every share listed); its `reason` may also be `listing_incomplete`, a listing that ran out of time or ended on an error (2.13).
- `technical_report.json` 2.25 (additive). A domain's `credential_testing` block may carry `already_recovered`, mapping each account whose password the assessment holds to the route it came by (`cracked_hash`, `guessed`, `environment` or `other`). It is not bounded by the 200-account `accounts` list. A finding whose kind of hash was never attacked for one of those accounts now reports that account as `already_recovered` instead of `not_tested`. Never a password.
- `scope.json` 1.2 (additive). The engagement scope file joins the output contract, with a published schema (`engagement_scope.v1.json`) and `schema_version` `scope-1.2`. A new `asset_scope` block holds the allow and deny lists of hosts and accounts, `dc_access`, the revision, its `digest`, who decided it and when, how each entry resolved against the directory (`resolution`), and what was left alone because of it (`refusals`, `backstop_hits`). The block carries a `record_id`, and revisions are comparable only within one record. Files written as `scope-1.0` and `scope-1.1` carry no such block and stay valid.
- `inventory/*.json` inventory-1.2 (additive). Every inventory file now carries the same envelope with `schema_version` and `record_type`, `host_patch_level.json` included. In `gpos.json`, `name` follows the same rule as the attack graph label, and `properties` carries `gpo_guid` and `displayname` (1.1). A record of a deleted object, which a scan reads only with a privileged account, carries `tombstoned` set to true; its `enabled` is the value the object had when it was deleted, so leave such a record out of any count of accounts (1.2).
- `environment_changes.json` 1.2 (additive). A change whose revert is scheduled for the final pass of the run carries `revert_scheduled` (`end_of_run`). While it is present, `revert_status` holds the fallback that applies only if that revert does not happen, and the field is removed when the change is reverted or the pass ends. A change that reaches `reverted_confirmed` no longer keeps the by-hand instruction written while it was in place (`manual_cleanup_instructions` is null). The run's structured event stream announces such a change with the new `environment_change_revert_scheduled` event, and `environment_change_failed` is sent only when no revert will be attempted or the revert did not happen.
- `scan_summary.json` 1.0 (additive). Now carries `schema_version`. A file without it was written by 14.0.0 or earlier.
- `memberships.json` membership-1.0 (additive). A snapshot a run writes before any collection now also carries `schema_version` and `domain`.
- The unauthenticated user list (`users.json` in each domain folder, the one outside `inventory/`) has a schema but no version marker, because the file is a JSON array. It moves into the inventory envelope at the next major release.
- `recheck_result.json` adscan.recheck_result/1 (additive). The document `adscan recheck --json` prints, written in each run folder, now has a published schema (`recheck_result.v1.json`). It gains `credential`, which says whether the reads used the workspace's account or one given with `--username` and never carries a secret, and each item gains `not_recheckable_reason`, the declared reason it cannot be re-checked read-only.
- `events` adscan.events/1 (additive). A run under an online PRO licence writes one `licence_notice` event at launch when the licence server was not reached, a domain is waiting to be registered or the contract end is near. A licence notice never changes the exit code, and 78 with `license_refusal.json` stays the only exit code the licence produces.
- `adscan license status --json` 1.1 (additive). The output now carries `schema_version` and a published schema (`license_status.v1.json`). The fields `contract_term`, `contract_ends_on` (null when the contract has no end date), `contract_days_remaining`, `document_valid_until`, `renews_automatically`, `last_refreshed_at`, `last_check_in_at`, `last_check_in_result` and `notice_level` keep the contract and the licence document apart (1.0). A `licence_notice` block, null when the server answered and nothing is waiting or ending, carries the dates a platform needs, with `server_reached`, `works_offline_until`, `contract_ends_on` and the `pending_domains` each with its `assessment_allowed_until` (1.1).
- `adscan license check --json` 1.0 (additive). New output with `reachable`, `cause`, `fix`, the `route` steps (`proxy`, `dns`, `tcp`, `tls`, `health`, `clock`, each with `ok`, `detail` and `cause`), `sent`, a `licence` summary and the same `licence_notice` block. Published as `license_check.v1.json`.
- `adscan license register export` 1.2 (additive). Each usage line gains `run_status` (`complete`, `partial` or `interrupted`, null on a recheck) and `domain_sizes`, one entry per domain the run assessed, with no identifier. It counts users, computers split into servers, workstations and unknown operating system, enabled computers by privilege tier, domain controllers and enterprise certificate authorities (1.1). On a run with an asset scope it also carries `computers_in_asset_scope`, `computers_excluded_by_asset_scope` and `computers_asset_scope_unconfirmed`, the figures of the report's network-reach statement, and all three stay null without one (1.2). Every field is a whole number or null, and null means the run did not count it.
- `ledger` adscan.ledger/1 (additive). An item that was not re-checked can carry the read that was missing after its reason code, as in `check_skipped:host_registry_not_read`. Split `evaluation_reason` on the first colon to read the code alone. `coverage.json` and `observations.json` gain the per-host families `host.registry.*`, `host.smbv1` and `smb.share_access`, recorded on every run that sweeps hosts.

## [14.0.0] - 2026-11-10

<!-- release-cut: marketing and CTA lines are dropped from release notes, not shortened. -->
<!-- release-cut: web-platform internals go to appliance/CHANGELOG.md; this file names only Enterprise capabilities a free reader is missing. -->
<!-- release-cut: write the effect. The reason it used to be wrong belongs in the commit message. -->
<!-- release-cut: one line per outcome. Several fixes to one surface become one line about where it ended up. -->

### Added
- One command now scans the domain and renders the branded Client Deliverable Kit. `adscan ci --generate-report` takes every report option `adscan deliver` takes (document selection, frameworks, theme, branding, client name and logo, custom cover and back page, outputs) and renders through the same pipeline. A scan whose results stand but whose deliverable did not render exits 4.
- Scan policies decide what a scan does and how hard it works the network, and replace the workspace type. Three ship. Lab / CTF runs every check at the Fast pace, Audit runs attack steps that roll back on their own at the Normal pace, and Production-sensitive sends no password guess and runs nothing that changes the directory, locks an account or makes another system authenticate to the scanner, at the Polite pace. Attack steps are always mapped and the weakness each relies on is always reported, so turning off Kerberoasting never hides the Kerberoastable accounts.
- A policy also sets how close password guessing may go to each lockout threshold, what the scan aims at, whether it follows trusts and opens pivots on its own, cracking effort, online hash lookups, poisoning, bait, whether attack steps run unattended, and what it leaves in the directory. A policy for a real environment cannot widen the scope on its own, plant bait unattended, send a hash online without asking or keep its changes. Save your own, run it with `adscan ci --policy`, manage it from the host with `adscan policy`, and `policy review-new` tells you which checks arrived after you saved it.
- Scan speed has four levels (Fragile, Polite, Normal, Fast), set with `--pacing`, tunable per setting and savable as a pace profile. The policy caps the speed, and ADscan slows down on its own when a server starts to struggle, leaving one that stops answering alone and recording its remaining checks as not assessed.
- PRO workspaces keep an engagement history that records which findings and attack steps are new, fixed, reopened or not re-checked on every run (`adscan engagement status`, `history`, `export`). `adscan recheck` re-verifies an earlier scan's findings read-only, with no new scan, and can repeat one attack step or walk one path to see where it now stops.
- Every finding and attack step carries the command that proves it exists and the one that confirms the fix, in PowerShell and a Linux equivalent where one applies, filled in with your domain controller, domain, accounts, template and certificate authority. Passwords and keys are left for you to type.
- Running an attack path shows the plan first, then each step as it starts and settles with its technique and MITRE ID, and a plain cause when a step does not complete. A step-through mode asks before each step, and a path the policy cuts short names the check that would let it be proven.
- Both reports state how many enabled computers the assessment reached and which network segments gave no answer, declaring an unreached computer as not assessed. The connection check can validate trusted domains as well as the origin, each with its own controller lookup, port check, sign-in and account counts.
- ADscan detects AD CS ESC12, a certificate authority whose YubiHSM2 password sits in clear text on the CA host, with two read-only registry reads that never read the password.
- The Endpoint Defense section shows, per host, which kind of product was active, any product installed but not running, the LSA protection and Credential Guard settings, and what the assessment proved there. Tier 0 hosts with no active EDR get a recommendation to deploy one.
- `workspace purge-secrets` removes the passwords, hashes, keys, tickets and certificates a workspace recovered and keeps its findings, attack paths and history, so a later re-test still compares with it. The removal is recorded with who ran it.
- `adscan run --plan plan.json` runs a scan, a connection check or a deliverable kit from one reviewable file that names credentials by reference, with a versioned progress stream through `--events-file`.
- Both reports state which edition of each compliance framework they map against and where a later one is published, and scorecards report verified-clear on attack surfaces the scan enumerated and found nothing abusable on.
- The Enterprise platform adds an Executive Progress Report for the board, a summary after every assessment and an immediate alert when a new route to Tier 0 is executed. The appliance runs on an offline license file checked on the appliance itself and updates without being rebuilt.

### Changed
- `adscan ci` needs a scan policy and runs at its pace. `--type` and `set type` change nothing and print the equivalent policy command, and an existing workspace moves to the built-in policy its type stood for. `adscan execute` is now part of PRO beside `adscan ci`, every action stays available in `adscan start`, and the free tier exits with code 42 after the PRO notice so a pipeline never reads a skipped scan as a success.
- When the policy skips something an interactive scan says so at that moment and names the command to turn it back on. Both reports state the policy and pace each assessment ran under, and an excluded check reads as not assessed, never as clean.
- `adscan ci` and `adscan execute` keep their workspace by default and `--ephemeral` deletes it. Logs live inside the workspace with every password, hash, key and ticket masked, and deleting a workspace removes everything it left on the machine, including the per-scan working copies earlier versions left behind.
- Findings are rated by how certain the evidence is. A CVE a probe confirms stays Critical, one inferred from patch level is High and names the update, and configuration findings reach Critical only when an attack relying on them was carried out. ADscan Priority is the score the scan computed on every surface, never a CVSS figure, and routes that stop on a Tier 0 account without reaching the domain have their own reach class, Tier 0 control.
- Reverting ADscan's directory changes is a policy setting, on in Audit. An unattended run removes what it created and reads each object back, trying a cleanup-only account your team provides first, and the report names who removed each change. Audit runs the steps only a cleanup account can undo only when one is supplied and confirmed as an administrator.
- ADscan never resets the password of krbtgt, a managed service account or an Entra ID sync account, and every password change sits in one policy family, off in Audit and Production-sensitive. An unattended audit never copies a certificate authority's key, and certificates the assessment obtains are revoked at the end and the revocation confirmed.
- An attack path that uses a logged-on session shows each step on its own and acts with the rights of the account that holds the access. What it writes is decided from the session user's group memberships, so only a domain administrator's session leads to a temporary account, and any other session is proven with one read-only command. Sessions now include users signed in at the console or over Remote Desktop.
- Checks are classified by what they touch. Zerologon runs under Production-sensitive, PrintNightmare and Drop the MIC 2 are read from the host's configuration and update level, Drop the MIC tests its flaw within the lockout budget, the pre-Windows 2000 computer check counts as a password guess, and `ADSCAN_PORTSCAN_NMAP_TIMING` caps nmap at `-T4`. Patch-level CVE checks read installed updates with administrator access whenever ADscan holds it.
- A network interface is no longer asked for at start. An unattended run poisons on each adapter with a known domain host behind it, coerced authentications are captured on every segment, each directed to the address that reaches that target, and `set listener-ip` declares the callback address when it sits on none of your interfaces.
- Compliance sections declare only the DORA and NIS2 requirements an identity assessment can evidence, describe ISO 27001 controls in ADscan's own words, cover two more ENS Anexo II measures and cite each requirement the way an auditor writes it. Anti-malware is never conformant while an antivirus is installed and not running, audit-policy controls are decided only from observed evidence, and no control reads as both verified and never tested. Conformance percentages move.
- The trust matrix states what each trust is (its kind, transitivity, SID filtering, selective authentication and ticket forwarding), with both sides shown where they differ.
- Offline mode turns AI off, and no provider, local or remote, is contacted.

### Fixed
- Attack-path diagrams in the report draw an account or host that a route reaches through a session and then takes over as one box, from Access to Compromised, with the step between them under its own proof status. A stage is filled only when a step ADscan executed reached it; otherwise it is dashed and marked mapped, and a directory relationship leaving it draws as mapped. Long routes now wrap row by row, left to right.
- Scans stay inside the agreed engagement scope. A step acting on a domain outside it, a host another domain owns, or a SQL linked server outside the scope is mapped and reported as not executed. A route that compromises an in-scope domain and continues into an excluded one now counts only up to the in-scope domain, as validated end to end when it was, and the domain it would reach next appears in a separate "Reach beyond your scope" block, outside every in-scope figure. Unattended scans no longer stop to ask which trusted domains to include.
- Scans hold back any sign-in that would bring an account to its lockout threshold. ADscan counts every sign-in it sends with a password, hash or key over Kerberos, LDAP, SMB, WinRM, MSSQL and RDP, keeps the reserve your policy sets, and in a real environment reads each domain account's live failed sign-in count before using it. A rejected or empty password is never sent, and fine-grained password policies are honoured when spraying.
- Every policy switch holds whichever path reaches the technique. Password resets, shadow credentials, group changes and replication reached through GenericAll or Owns, connection probes, pivots, local credential reuse, share mapping, sprays, and passwords read from descriptions or Group Policy files each follow their own check, and a blocked step reads as excluded, never as attempted. When an operator decides each step, silence approves nothing and a timed-out approval reads "awaiting approval".
- A scan that mapped routes to domain compromise without running them no longer reports that the domain held. The recap, the Security Assessment Report and the free report give the same counts of routes declined, excluded or awaiting approval, and a scan whose collection or path search does not complete says the assessment is incomplete, with `adscan ci` exiting 3. That includes a collection cut off because a domain controller stopped answering, and a SQL Server collection Kerberos refused for clock skew: each reads as incomplete and names what it could not read, so a linked server it could not reach is never presented as absent.
- Every change ADscan makes to your directory is listed as what it is, passes the same consent rule as a password reset, and, when it could not be undone, says why and who acts next. Owner restores work and read the value back, a password reset is skipped when the account's credential is already held, and the ESC9/ESC10 cleanup removes only the key credential ADscan added.
- No recovered password, hash or key is written into the attack graph or the technical report, so none reaches a client deliverable, and the account ADscan creates for itself is never listed as a compromised credential. Secrets passed to a scan never reach the log outside a workspace, and the `start_auth` password prompt hides what you type.
- Figures agree across both reports. The ordinary-account figure counts the Tier 2 accounts on every page, recovered-password counts say which accounts they cover, and the coverage figures count as executed only the 68 techniques ADscan runs. Eight techniques carry a corrected ATT&CK mapping.
- Start Here lists only changes a client can make, each naming its object, and keeps the containment of credential material the assessment took apart from the exposure fixes. Remediation leads with the change that closes the technique, commands print on their own with no comment lines or internal placeholders, and accounts read the way an operator writes them, so "KHAL.DROGO@ESSOS.LOCAL" reads "khal.drogo". It no longer asks you to revoke the permissions Account Operators and the Exchange security groups hold by default, or to enable Credential Guard on a domain controller. Account Operators' default control reads as one action, keeping the group empty, and the Exchange permission inherited from the domain root points to the Exchange cumulative update and Setup /PrepareAD.
- Attack paths no longer count a session on a computer as control of it. The attack-surface map shows where each route ends, a Backup Operators chain names the domain controller it acts on, a multi-domain forest ends each route in the listed domain, and the same scan gives the same routes on every run.
- ESC6, ESC11 and Certighost are checked once ADscan holds a credential that administers the CA host, and each AD CS technique has its own name. Managed service accounts are no longer reported as Kerberoastable or AS-REP roastable.
- A credential captured off the network is filed under the domain it belongs to, and a password leaked in a directory attribute that opens another account is reported as that working credential.
- ADscan puts the host clock back to real time when a scan ends, even when it fails or is stopped. A run stopped by a signal exits with that signal's status, `deliver --output` writes to your folder instead of inside the container, `--terminal-relations` confines execution as well as the listing, and ADscan PRO no longer shows the PRO upsell.
- The Enterprise platform shows the report's own figures and verdicts, and closes an item only when the check that observes it ran again, otherwise reading "Not re-checked in the latest scan".
- A step left unrun behind another step's operator decision now reads "depends on a step awaiting approval" or "depends on a step the operator chose not to run" in both reports, as it already did on the console, and a route awaiting approval says whether the request went unanswered in time or no operator was present.
- The Security Assessment Report names the account behind a password left in a description and says when the scan policy kept the value from being tried, names the Tier 1 accounts beside the ordinary-account figure, picks its "most proven fix" card by what the scan actually executed, and files a forest root as a domain rather than an account.
- When the AD Password Hygiene Report is not produced, the console says why and names any credential the run recovered, and the unauthenticated summary counts AS-REP roastable accounts from every source that answered.
- White-label kits now carry only your brand when the install holds the white-label entitlement. Before, `deliver --branding whitelabel` could not read that entitlement and rendered co-branded without saying so. Every document in the kit is covered, the MITRE ATT&CK Navigator files included, and a white-label request on an install without the entitlement now prints a warning.

### Removed
- `--keep-workspace` is gone from `adscan ci`, `adscan execute` and `adscan doctor` since keeping the workspace is the default. A command that still passes it stops and says to drop it or use `--ephemeral`.
- NetExec is no longer bundled, so the images are smaller and `adscan install` and `adscan check` no longer list it. Every technique already ran on ADscan's own stack. The `session` reverse-shell command stays on development builds only.

## [13.2.0] - 2026-10-10

### Added
- ENS is now scored against a scope the client declares (profile plus the level of each of the five security dimensions), with the category derived from it, instead of an assumed category. A measure the scope does not require, or one met by a compensatory measure, is reported with the article behind it and sits outside the score. The CCN-STIC 890A and 890C profiles use their own applicability tables. Declarable from the workbench, the Enterprise platform, or `adscan execute compliance_scope`.
- Both reports and the Enterprise platform now state how long the assessment took, and how long it took to reach full domain control. The two are labelled apart, and a run that reached no domain compromise makes no such claim rather than showing a zero.
- Recovered NT hashes are now cracked locally against ADscan's corpus before the scan moves on, under a time budget you pick from estimates measured on your hardware. It takes the hashes the breach lookup never saw or could not reach, which used to go untested. GPU cracking also now works in `adscan ci` and `adscan execute`, not only in the interactive workbench. `ADSCAN_NO_LOCAL_CRACKING=1` opts out.
- The Client Deliverable Kit now includes an AD Password Hygiene Report whenever credential recovery ran: recovery rate, coverage per privilege tier, and the groups of accounts sharing a password, with native remediation. It never prints a recovered password, and is absent rather than reporting a clean result when no recovery was attempted. The Enterprise platform serves the same analysis.
- Both reports now carry an Endpoint Defense section: which hosts were examined for antivirus and endpoint detection, what was observed, and what the credential-extraction techniques did where a product was active. It publishes no coverage percentage, since protection is only examined on hosts a technique needed to reach, and states the unexamined hosts as their own figure. Installed-but-not-running is reported apart from absent, and a Tier 0 host as its own figure rather than averaged in with a laptop. The kit adds `endpoint_defense_appendix.csv`; the platform serves the same view.
- Every credential dump now shows the host's endpoint-protection posture before it runs, not only `dump_lsass`, and records which method recovered the credentials: the in-memory read or the hive-export fallback. Those are different answers for a SOC, since the first leaves no disk artifact. Nothing detected is never presented as a host having no protection.
- ADCS ESC15 (EKUwu, CVE-2024-49019) gained a Schannel route that needs only the one vulnerable template, where the original needs a second template accepting an enrollment agent. ADscan tries it first where the directory answers over LDAPS and falls back otherwise; an operator can force either.
- Three new findings: Certighost (CVE-2026-54121), where an unpatched Certificate Authority still exposing the domain-controller chase fallback lets a standard user obtain a certificate that authenticates as a domain controller, detected read-only without requesting one; a decommissioned Certificate Authority still trusted for authentication, whose certificate left in NTAuthCertificates keeps domain controllers accepting the logon certificates it issued; and unconstrained Kerberos delegation on a non-domain-controller, listing each affected host.
- Deliverables can carry your own branding: `adscan deliver --branding {adscan,cobrand,whitelabel}` co-brands or removes the ADscan mark, and `--client-cover`, `--client-back` and `--client-logo` supply your own cover, closing page and per-page logo. The Security Assessment Report is also written as HTML beside the PDF, `--theme <file.css>` applies your own stylesheet, and `--emit data` writes `report_model.json`, a branding-neutral export of the report's data.
- `adscan execute` can now run the credential dumps without the workbench: `dump_lsa`, `dump_sam`, `dump_lsass`, `dump_dpapi`, `dump_registries` and `dump_host`, each with its own target and credentials.
- LDAP channel binding is now assessed over StartTLS where a domain controller firewalls LDAPS, so enforcement is reported as Required or Not enforced instead of Unknown.

### Changed
- Every client surface now counts findings by the rating the report tells you to plan from. The counts totalled what a technique is worth in any directory while the cards, compliance verdicts and platform showed what this assessment observed in yours, so one scan read "0 Critical" on its cover and a different count in the platform. The baseline band is still published beside each finding, with the method behind both grades.
- Client deliverables no longer print a CVSS score. Only 17 of the 93 finding types map to a published CVSS vector, so the rest were rated with a decimal nobody could recompute; a methodology annex now states how ADscan's own severity is produced. `ADSCAN_REPORT_CVSS_BASE=1` prints the Base score beside its vector for a tender that requires it by contract, and a named CVE keeps its NVD score. Compliance verdicts across all six frameworks now read the severity band: verified over 610 requirements, no verdict changed.
- ADCS ESC15, ESC9 and ESC10 are now actively confirmed during collection instead of inferred from template attributes. Each depends on the authority's patch state or the controllers' certificate-binding enforcement, neither readable over LDAP, so the findings used to ship as flat criticals that were false positives on a hardened environment. ADscan enrolls one self-subject certificate and inspects the result, minting no privileged identity: a hardened environment withdraws the finding and records a verified control, and a check that could not run says so. `ADSCAN_NO_ESC15_CONFIRM=1` and `ADSCAN_NO_ESC9_CONFIRM=1` skip the issuance.
- Relationship and ACL findings (excessive control rights, delegation, DCSync, ADCS enrollment) now fire only where the right crosses a privilege tier upward or a forest trust, so the report lists real tier-crossing exposures instead of thousands of same-tier rights that only shape an attack path. The excessive rights are consolidated into one "Excessive Rights Across a Tier Boundary" finding naming each crossing.
- Finding Affected Assets now name the object that carries each weakness and the object to remediate, not just where a path ends: DCSync names the account holding the replication right, roasting labels each account cracked, attempted or exposed, and staleness findings show the measured password age or OS version. Every asset carries its privilege tier so the most critical are first. "Domain Admin Sessions" is now "Privileged Sessions on Lower-Tier Hosts".
- The compliance framework is now an explicit choice for an audit engagement, never one ADscan picks. `adscan ci --generate-report` used to default to ENS, so a client regulated under DORA or PCI DSS could receive a verdict against a regime they are not subject to. An audit run asks for `--frameworks` and refuses to render without one; a CTF or lab run is never asked; and a report with no mapping says so instead of omitting the section silently.
- The lab writeup is now a practice-target artifact only, produced on no automatic audit path including `adscan ci`: it was the one place a run wrote every recovered secret in cleartext. `adscan writeup` on an audit workspace still gives the evidence spine as an engagement record, with secrets replaced by their shape; `--full-credentials` gives the full table. It also tells one timestamped story per attack path actually walked, replayed from the execution record: two walked paths used to be fused into one chain whose own timestamps refuted it, and could state neither path's duration.
- Credential recovery now reports coverage against the four privilege tiers the rest of the product uses, so a Tier 1 server or application admin is no longer counted as standard. Tier 0 is split between accounts controlling the domain directly and accounts one technique away. An account that could not be placed reads "Not graded" on its own row.
- Local password recovery now asks about a stage that will not finish in the time it has, instead of stopping it quietly. Where the measured estimate exceeds the time left you can give it the time, skip it, hand it to a background job, or let it stop early knowingly. Every outcome but letting it finish still reports a test that stopped before working through the candidate set. An unattended run is never asked.
- The spray eligibility panel now accounts for every name as a funnel: listed, skipped because the engagement already owns them, held back for lockout safety, and actually sprayed. A domain of 186 users read "1 eligible / 9 total" with no way to find the other 177. Spraying a domain you already own is also your decision now rather than a silent refusal, with the user-side spray defaulting to No. Nothing about what gets sprayed has changed, and lockout safety is unchanged.
- A password candidate found in an LDAP attribute or a share file is now shown inside the text it came from, with the matched span highlighted and the detector rule named. A twelve-character string is a leaked password or a ticket reference depending entirely on the sentence around it, and that sentence was discarded. Long values are windowed around the match so the candidate cannot be clipped out of its own evidence.
- `explain` now answers "what will my SOC see" for every technique, and says so plainly where the answer is nothing. Fifteen techniques had no detection section, so a reader could not tell an undocumented technique from a silent one.
- An attack step that ran but did not complete now states the specific reason instead of a bare "stopped here": a roast whose hash was captured but not cracked reads as attempted with the hash in hand, not as a never-executed theoretical step. The underlying weakness keeps its own severity regardless.
- Each of the two account figures on the report's exposure page now states which accounts it counts. Both numbers are unchanged, but read one under the other they said "nobody is exposed" and then "everybody is exposed". Where no account reaches a Tier 0 host, the page says that instead of describing reach that is not there.
- Constrained Kerberos delegation is now rated by its abuse power, with protocol-transition ranked above Kerberos-only, and a configured resource-based delegation trust is its own backdoor-review finding, separate from the write right that can set it.
- The Enterprise platform's compliance view now shows a control awaiting your confirmation as its own state, with its own colour, filter and count, instead of displaying it as conformant. These sit outside the score until you answer.

### Fixed
- The ADCS ESC14 (altSecurityIdentities) routes now execute to compromise instead of erroring out. Steps authenticate as the controlled target rather than the wrong identity, terminate at the account actually compromised rather than over-reporting Domain Admins, and remove the machine account they create, which an ordinary impersonated account could not delete. The finding is reported wherever a principal can write a target's mapping and enroll, not only where a specific vulnerable template existed, and no longer surfaces guest and default accounts as targets. Template selection is automatic, as for ESC1 and ESC2.
- ADCS ESC4, ESC6 and ESC7 now reach domain compromise on domain controllers enforcing strong certificate binding (KB5014754), where they previously aborted: the impersonated account's security identifier is embedded during enrollment, as it already was for ESC1, ESC3 and ESC13. An ESC9 or ESC10 step against such a controller now reports the honest outcome, that the escalation is not viable, and records the refusal as a verified control rather than a cryptic failure.
- A finding's rating no longer depends on which deployment, render or page is reading it. The scan records the rating it computed, so the platform reports what the assessment decided instead of deriving it again: in an appliance deployment the 76 finding types with no CVSS vector all resolved to zero and displayed real findings as Informational, and a finding counted Critical on the dashboard could open as High on its own page. The first report from a fresh workspace also counts what the scan found, so generating it once and twice give the same figures.
- A finding affecting a Tier 0 account is now rated as one, in the finding and in every finding derived from a proven attack step. The overlay reads the privilege tier the assessment stamped on each affected asset, so an account holding the domain through control-plane group membership counts as Tier 0 the way the report's own legend says. It was reading a field nothing writes and an older boolean blind to membership, so a privileged account's exposed password rated the same as an ordinary user's.
- Client-facing figures and headings now describe what they are. The cover no longer calls its severity counts a baseline distribution, the remediation roadmap's attack-path row no longer prints a hand-typed 9.8 and the word Critical that no grading produced, a route with no title is named by its two ends instead of "Attack Path: Attack Path", and the severity methodology no longer lists a condition that cannot raise a grade. The free report now shows both figures behind each grade, which its own scoring section had promised and no card carried.
- The Start Here work order now states what the order is, once. It was described four ways in the paid report and three in the free one, two still saying the list leads with what ADscan proved, which stopped being true when proof became a marker rather than the sort key. Every surface now reads one sentence: containment first, then by how many attack paths each fix closes, cheapest first on a tie. The order itself has not changed.
- A report now discloses credential material the assessment took out of the environment, and every file it wrote on your machines. The containment section states what left, what was in it, where it went and what that obliges, with the day to search your own logs. A process dump, saved hive or uploaded helper is reported either as deleted with the removal confirmed or as still present with the command to delete it; previously these appeared in no deliverable at all. Where the directory database itself was copied it says so, krbtgt included, with the double reset that stops a forged ticket outliving the rotations.
- The cleanup record now covers every change an attack-path step makes. Six steps undid their own work through a private path the record never saw, among them creating an account and adding it to Domain Admins, granting full control over an object, and overwriting a logon script. Each is recorded as made and verified when reversed, and a change left undone when a session ends is reported as needing manual cleanup with the native command. Two renders of the same assessment can also no longer disagree about whether the directory was modified.
- Every object a remediation command names is now the real object the finding pinned or a visible fill-in. Three commands in one kit named objects the client's directory did not contain, and one left an account slot blank on a page whose own affected-assets block named it. A command meant to be pasted now takes the share, file, account and host from the assessment, with an angle-bracket fill-in only where the choice is genuinely the client's.
- Reports no longer credit a control ADscan did not observe, or let an absent result read as reassurance. A replication right read from the directory but not exercisable, because the protocol needed ports the assessment's position could not reach, is reported as present and attributed, with a statement that this is not evidence the controller refuses replication. An ADCS finding whose authority was unreachable asks the two questions that are the client's to answer, and stays a declared data gap.
- A containment instruction now says which clock its instant came from. ADscan synchronises the assessing machine's clock with the domain controller mid-run, so an instant recorded after that belongs to the controller's clock, which is the one its Security log is written in. Where nothing places an instant in any clock, the report points at the assessment window instead of naming a moment the client cannot find, and it no longer reads an empty log search as proof that object-access auditing is disabled.
- A group membership obtained during a scan is now always visible to attack-path search. When a step added a principal to a group, the engine could keep answering from the membership picture held before that write, so a later step depending on it was reported unavailable: coverage lost in the one direction that matters, because it understates what an attacker can reach.
- A yes/no confirmation now always returns the answer you gave it. The prompt layer could resolve a confirmation to its own default without reading your reply and without saying anything on screen, which on a prompt defaulting to yes meant proceeding without consent. Where there is genuinely no terminal, as in `adscan ci`, the documented default applies as before.
- Credential dumps now complete in several cases where they used to fail. A dump a just-proven access step unlocked is no longer refused with a message telling you to obtain the host's machine account first, which is the very thing the dump recovers. The Backup Operators escalation reads a domain controller's SAM and LSA secrets in place again, and now without writing anything to disk, so it leaves no file for an endpoint product to find. A read interrupted on every attempt is recognised however the failure surfaces, so the dump keeps its fallback instead of stopping on a bare SMB error. And dumps, remote registry and service control now succeed against servers requiring SMB3 encryption, the default from Windows Server 2016 onward.
- Where an endpoint product was independently confirmed active, a read interrupted on every retry is now assessed as that product interrupting it, with the basis stated and the host and window given so you can confirm it in your own console. Where none was confirmed, the interruption is reported without attributing it to anything, because a transient fault looks identical. The assessment never claims the attack was blocked: in several of these cases the credentials came out anyway. The observation also reaches the platform's attack-step panel for all four dump techniques, DPAPI included.
- Recovered credentials are no longer lost, mis-ranked or mis-attributed. A second, narrowly scoped DCSync run no longer rewrites the domain's register from scratch, so a full replication of several thousand accounts is not left holding one entry. Recovering a cleartext no longer discards the NT hash, so pass-the-hash and Kerberos reuse stay available; a scraped candidate no longer outranks replicated key material; a credential in `DOMAIN\user` form no longer fails verification with a parsing error; and a password recovered by breach lookup is credited to the lookup rather than claiming replication returned it.
- Accounts your team has already deleted no longer count as part of the enabled user population. A deleted object keeps the flags it had when removed, so every figure built on that population inherited them: account totals, the spray candidate list, password-policy and stale-account findings, and the denominator under the exposure percentages. On one engagement seven of the nine accounts a spray reported as its population were deleted. They are now counted separately, so your deletions read as the remediation they are.
- Cracking time estimates are now measured, and never quoted from a reading taken under contention or by an older method. The figure came from a synthetic benchmark that overstated real speed by 1.7 to 15.5 times and ignored how many hashes were loaded, so fifty salted accounts were quoted as one. A tier is now planned from a short real attack in the configuration the crack will run, the graphics card is reserved per machine rather than per session, and a reading taken without the card to itself falls back to the calibrated figure, labelled provisional. The password-hygiene figures are brought up to date when a background attack finishes, so a report no longer states two of fifty passwords fell where thirty did.
- A host whose graphics driver was upgraded while the previous version was still loaded no longer kills the scan before it starts. The run used to end on container internals about a missing socket, naming neither cause nor fix, for a card only password cracking wanted. ADscan now checks the driver answers and otherwise runs without it, naming the loaded version, that the fix is to restart, and that captured hashes are still reported for cracking offline.
- A password written beside a misspelled or abbreviated label is now reported, in an account's description and in share files alike. A service account whose description read "Psswd: " followed by its password went unreported, because detection ran only the rules understanding correctly spelled labels. The vocabulary now covers the forms people actually type, in English and Spanish. Dates, job titles, reminders that merely mention a password, and the shapes that resemble one are still left alone.
- A credential found in a readable share now names the account it belongs to, when the file states it beside the secret, so a password belonging to an account one step from domain control is no longer rated like an ordinary user's and the rotation command can name what to reset. A secret with no owner named nearby is still reported as the file alone, because sending a client to rotate the wrong account leaves the exposed one live.
- An attack step now names the account that acted, not the group it belongs to. Where the privilege comes from a group or a broad identity such as Authenticated Users, that collective sat in the acting principal's slot, so one sentence told a client that Backup Operators controls its own member and another credited a recovered credential to every authenticated user in the domain. Where no single account can be identified the sentence says a member of that group.
- By-design Tier 0 rights are no longer reported as client vulnerabilities. A principal already Tier 0 administering its own PKI, `NT AUTHORITY\SYSTEM` and the machine service identities holding full control over directory objects, the built-in Exchange self-management entries beside real Force Change Password findings, and an Azure AD Connect sync account's replication right are each classified as Tier 0 hardening items instead. A genuine cross-forest escalation from a Tier 0 principal is still reported. A certificate template localized in the directory's own language is also no longer listed twice.
- The standard-user exposure figure no longer counts routes running only through a file-share access right, such as an over-broad share ACL on a domain controller. Share access is reported as its own exposure finding, not a compromise route, so the exposure figures and choke-point blast radius match the validated attack-path set.
- A route ADscan confirmed and deliberately did not execute, because running it would have disrupted production, is now its own figure rather than counted among paths found by configuration analysis. Its card reads Not Executed for Safety rather than Theoretical, and says whether the withheld step was the route's last or sat mid-chain. The summary states what was withheld and that the decision was ADscan's own: it is never presented as a control in your environment having stopped the attack.
- A report no longer declares route discovery was sampled when it completed, nor prints two different numbers for its own "routes to full domain compromise" headline. The coverage statement is written by the computation that produced the routes, and reachable Tier 0 assets are shown as a separately labelled figure. The end-of-run panel also no longer reports "no paths found" where routes were identified and simply not walked end to end.
- A direct member of Backup Operators, DnsAdmins or Print Operators now shows the full validated route to domain compromise instead of one that stopped at the group.
- Client Deliverable Kits no longer collide or carry stale documents. Two kits built from one workspace on the same day collapsed into one, the second overwriting the first, with the platform serving the newer file under the older kit's name. A kit now carries the time it was built, keeps its own index, stays downloadable after a later one, and contains only what that run produced. A deliverable that cannot be produced fails the run and names itself, and a document whose client-specific half is missing opens by stating it is incomplete, with the operator warned before the kit is handed over.
- The AD Control Coverage Report no longer denies or misplaces observations the same kit reports. It stated the run produced no observed-good reading at all, which was false on any run that recorded some, while the compliance section marked controls conformant off exactly those readings. It now says how many were recorded and where, and lists them itself when no regime is selected. It also states its ENS coverage from the same declaration the Security Assessment Report uses, so one kit never carries two denominators.
- ENS conformance is now stated against the measures your system is actually audited on. Four measures carried the wrong level and would each have produced a false non-conformity for a system certifying at the lowest category: `op.acc.5`, `op.acc.6`, `mp.com.2` and `mp.com.3` were marked MEDIA and are required from the lowest level. A workspace declaring no scope is assessed against the measures required at every category, and says so, rather than being assumed to be at MEDIA.
- The Enterprise platform's Defensive Posture figures no longer report a host as unprotected when its posture could not be determined. A probe that did not complete produced the same empty result as a host with nothing installed, so an unmeasured domain controller was listed as a Tier 0 asset without endpoint protection: a finding about the most critical asset in the estate the evidence did not support. Such hosts are now their own figure and left out of the coverage rate.
- The Enterprise platform and the AD Hardening Playbook now carry the Start Here work order and the Most Exposed Accounts ranking for a domain whose report came from the free CLI. Both derive from attack paths only a paid run had to hand, so a free-tier report recorded neither and the Playbook dropped the domain without saying why. A domain that genuinely has no attack paths records that explicitly, so an uncomputed ranking cannot read as an empty one.
- `adscan writeup` no longer contradicts itself about whether the domain fell, and carries the chain the scan proved. On a run that owned the domain the summary read "none of them end to end" while two sections below reported a path reaching full domain compromise. Where the executor's log held less than the attack graph, the document narrated the log, drawing the single hop that failed and never mentioning the three techniques that worked. It now leads with the same verdict the rest of the product reports, attributes the compromise to the one path that proved it, states the time from no credentials to full domain control, and says plainly when the run changed nothing.
- The free exposure report's attack-path step list now names the same techniques as the rest of the product: a step abusing a logged-on user session is narrated as the technique it is instead of dropped from the route, and a step that only records a precondition of the environment no longer appears as something that was run.
- DPAPI credential extraction now also recovers Scheduled Task and service-account secrets under the SYSTEM, LocalService and NetworkService profiles, so entries saved by a task running "whether user is logged on or not" are no longer missed.
- Messages that tell you to run a command now name one that exists. `adscan posture probe <domain>` was printed in fourteen places but `posture` is a workbench command typed on its own, and a pending-rollback warning pointed at `adscan cleanup hassession`, which has never existed. `-v` also now works wherever `--verbose` does, before or after the subcommand.
- The sample kit `adscan demo` hands you now carries the documents the product ships. Baked by hand in May, it still offered an "Executive Assessment Report", a standalone MITRE Remediation Checklist folded into the main report months ago, and a renamed "Coverage Matrix", so a new operator's first look was three filenames that no longer exist. The demo kit and the published example report are now both rendered by the delivery pipeline itself.

## [13.1.0] - 2026-09-25

### Added

- ADCS findings now state exactly one of three honest outcomes: validated (the vulnerable
  certificate authority was reachable and the escalation ran to completion), a data gap (the
  weakness was detected but its CA could not be reached to prove it, with the step to validate
  it), or directory hygiene (a decommissioned CA still registered in the directory); a data gap
  never reads as a confirmed critical. An ESC8 finding additionally names the web-enrollment
  transport the assessment relayed over (HTTP or HTTPS) and the observed channel-binding state,
  so the remediation targets the exact vector (disable HTTP enrollment on that CA first) rather
  than generic hardening.
- The report and platform now show a "Most Exposed Accounts" block under the exposure headline:
  the accounts the most compromise paths can reach, worst first, stating how many paths reach
  each one and how many were validated end to end. It names the top accounts to prioritise for
  Protected Users, tiering, credential rotation and LAPS, and collapses the long tail so a large
  domain stays readable.
- ADscan now identifies a directory-synchronization account (a Microsoft Entra Connect / MSOL_*
  sync account) that holds directory-replication rights and classifies it as a Tier-0 control-plane
  asset. Its ability to replicate every secret in the domain is surfaced in the report, the coverage
  report and the platform as a Tier-0 hardening item to confirm and contain, hedged as a capability
  to verify is authorized rather than an attack ADscan performed, so a replication account created
  for cloud sync is no longer taken for a benign service account or lost among lower-severity findings.

### Changed

- The remediation section is now one ordered "Start Here" list, led by how many of your affected
  users each fix removes exposure for (as "N of M affected users (X%)"), with the attack-path count
  as a secondary figure: a fix that protects more people ranks above one that breaks more graph paths
  but touches fewer accounts, and a fix on a path executed end to end leads the ones only mapped. The
  former standalone "Structural Choke Points" table is gone (a fix with no alternate route now carries
  a "durable fix" badge on its row), and the "Vulnerability Impact on Attack Paths" table is reframed
  as a subordinate finding register that points back to Start Here for the order to work in.
- The attack-path listing in the exposure report no longer prints one near-identical row per
  foothold: when several routes reach the same target by the same technique from different
  starting accounts, they now show as a single finding that names every foothold it opens from,
  so a fan-out-heavy domain reads as a handful of findings instead of dozens of repeats. The
  identified-path counts are unchanged; only the presentation groups the duplicates.
- The report's Compromised Credentials section no longer lists every account one row at a
  time once the domain has fallen. Credentials obtained by targeted techniques (kerberoast,
  GPP, LSASS, spray, ADCS, ACL abuse) stay listed individually as the breach story, while the
  full-directory extraction that follows domain compromise collapses into a single line stating
  the total and the secret-type breakdown, with the complete per-account list in the appendix.
  A fully-owned domain that used to run tens of pages of identical DCSync rows now reads in one.
- Shadow Credentials (a pre-existing msDS-KeyCredentialLink entry) are now presented as a
  persistence indicator to investigate rather than an attack ADscan performs. The operator
  panel groups and caps the objects so a Windows Hello for Business rollout no longer floods
  the terminal, and surfaces Tier-0 assets first. The client finding is now Medium by default
  (a detection, not a proven exposure), rising only when the affected object is itself Tier-0.

### Fixed

- Remediation and verification commands in the report and hardening playbook now run as
  written. Commands that touch a computer account or a certificate template use the
  object-class-agnostic cmdlets (a machine account is no longer handed a user-only cmdlet
  that errors on paste), account names that would be misread by the shell are quoted, and
  every place a command needs a host or address the client supplies now shows a clear
  fill-in instead of a made-up example, so a copied command targets the real object rather
  than one that does not exist.

- Attack paths no longer over-claim domain compromise through a logged-on user's session
  without proving the takeover of that user. Reaching a user's live session now requires the
  step that actually seizes it (dump its credentials or run code as it) before the path can
  use that user's own access, so a chain like "admin on host A, a user is logged on there,
  that user can RDP to host B" no longer silently escalates to full domain compromise on host B.
- Reading arbitrary files off a SQL Server host via bulk operations is now reported as an
  over-privilege finding, not an attack step: it is a file read as the SQL service account, not
  host takeover, so it no longer appears as a hop in an attack path. A non-administrator holding
  the bulk-operations permission (which it should not) is flagged with native remediation to
  revoke it; for a SQL administrator, where the capability is inherent, it is not reported as noise.
- The domain-scope attack-path listing no longer buries a separately compromisable host
  or account just because a larger kill chain happens to pivot through it: a stepping
  stone on the way to a high-value target now appears as its own finding, so the
  most-direct and the holistic views of a domain show the same set of targets. Pure
  waypoints that only ever sit inside a chain stay folded into it, and a target reachable
  only as a dead end that leads nowhere toward a high-value asset stays out of the
  high-value listing.
- Principal, group, computer and domain names now read consistently in human form across
  the report and the platform. The attack-path "reachable via" routes and the
  choke-point "start here" table no longer show raw directory labels (an all-caps
  `SERVICE$@DOMAIN`, a `Everyone@WELLKNOWN` sentinel, or a shouting built-in group). Each
  object is named exactly as your directory holds it: a built-in group in a localized
  directory keeps its own display name (an Italian "Computer del dominio" reads "Computer
  del dominio", not an English translation), so the names in the report match the objects
  and remediation commands you run on the domain controller, and an account or host reads
  as its lower-cased name.
- The domain-compromise exposure headline now counts real standard users correctly. It
  previously mixed in machine accounts pulled in through Authenticated Users, which roughly
  doubled the figure, and separately dropped accounts whose username carries a locale-specific
  character (the Turkish dotless-i or the German ß), which undercounted it. The headline now
  leads with real user accounts only (for example "100% of standard user accounts, 1,150 of
  1,150"), and the figure reconciles across the free report, the client report and the platform.
- Domain name resolution during collection no longer aborts the whole batch when a
  configured resolver entry is a hostname rather than an IP address; the malformed
  entry is skipped and resolution proceeds through the valid nameservers.
- An ADCS relay attack (ESC8) whose listener port was already held by another
  ADscan listener (for example, LLMNR/NBT-NS poisoning or the credential-capture
  listener started earlier in the scan) no longer crashes the scan with a raw
  "address already in use" error. The relay step now reports the listener as
  unavailable and the scan continues to the next attack path and the
  password-spraying phase.
- When an attack-path step fails and the remaining steps are skipped, the halt message
  now states WHY it failed (the underlying exploit / LDAP cause) instead of only "step
  failed", so a blocked compromise is diagnosable from the run output and logs.
- LDAP channel binding now derives its `tls-server-end-point` token from the domain
  controller's own certificate signature algorithm instead of always using SHA-256. Against
  a DC whose LDAPS certificate is signed with SHA-384 or SHA-512, authentication no longer
  fails with `SEC_E_BAD_BINDINGS`, which previously could leave a scan returning near-empty
  results instead of a clear collection failure. Standard SHA-256 certificates are unaffected.
- Attack paths shown for a single owned or named account, and for "attack paths owned",
  now stop expanding once they reach a Tier-0 asset and close with the shortest route to
  full domain compromise, instead of also listing every further account and group that
  Tier-0 asset can reach. This removes hundreds of near-duplicate routes to the same
  finding on domains with a control mega-hub (an Account Operators-style group) and
  brings these views in line with what the full-domain exposure report already showed.
- Exposure reports and the platform now materialize attack paths completely on far more
  large directories with control mega-hubs, instead of falling back to a sampled result.
  A Tier-0 group that only ends a path is no longer mistaken for one that multiplies
  routes, and a conservative memory estimate that depended on transient free memory no
  longer aborts discovery, which previously could render "0 attack paths" even where the
  domain had been compromised. When a result is still sampled under real memory pressure it
  is labeled with its coverage, proven and reachable routes are stated distinctly, and a
  compromised domain is never reported as having none.

- GPP credential harvesting (cpassword and autologon) now completes on enterprise domains. It
  previously walked the entire SYSVOL tree under a single time budget and, on a domain with many
  Group Policy Objects, ran out of time and returned nothing; it now walks only the policy subtree
  where GPP files live, with a per-share budget that keeps partial results. It also reaches each
  domain controller by its correct Kerberos name, so a multi-controller domain (where it previously
  addressed a controller by IP with the wrong service name and built duplicate targets) no longer
  fails to read the replicated policy.
- ESC8 and ESC11 execution now targets the specific vulnerable certificate authority the
  finding identifies, so a domain with more than one CA no longer dead-ends on the
  first-discovered or a decommissioned one. ESC8 web enrollment over HTTPS also no longer fails
  when the CA does not cleanly close the TLS connection: teardown is best-effort, so a slow or
  ungraceful shutdown no longer masks a certificate that was already issued.
- The report and the hardening playbook now agree on the fix order and the headcount: the
  playbook runbooks follow the same Start Here order instead of re-ranking by severity, the
  severity score and the remediation order are labeled as two distinct things, and the number
  of standard user accounts with a path to full domain compromise reads identically on the
  free report, the paid report and the playbook.

### Removed

## [13.0.0] - 2026-09-19

### Added

- Zero-credential attack paths now begin at an explicit "Unauthenticated (null session)" entry
  step. The kill chain reads from the no-credential start, through the account it derived, all the
  way to full domain compromise, instead of silently starting mid-chain as if the attacker were
  already logged in. It is flagged "Executable without credentials, confirmed" and sorts to the top
  of the attack-path list, and ADscan can now execute such a path end to end straight from that
  entry instead of stalling with "no starting point you control". The recovered-credential finding
  behind the entry is rated by its proven context. It is Critical when the no-credential chain
  reaches full domain compromise, so a run that proves a zero-credential takeover no longer reports
  zero critical findings. The explanation stays honest about the mechanism: the file is reachable
  because the server permits null-session access to that share, not because an anonymous permission
  sits on it. The finding names the principals with measured read access and the null/guest session
  as an access vector, so the full remediable picture lives in the finding itself.
- A domain controller that accepts an unauthenticated anonymous LDAP bind is now a first-class
  "LDAP Anonymous Bind Enabled" finding with native remediation: disable anonymous operations via
  dsHeuristics, strip the Anonymous Logon read grants, each with a before/after check and a
  validation bind that should now fail. Because it needs no credential to begin, it leads the
  0-30 day remediation roadmap.
- On hosts where the scan account is a local administrator, collection now reads six host-local
  credential-protection settings over the same session and flags the weak ones: LSASS not running
  protected (RunAsPPL), WDigest cleartext caching, LM hash storage, a weak LAN Manager auth level,
  weak minimum NTLM session security, and custom Security Support Providers allowed into LSASS. Each
  carries native GPO/registry remediation and a `Get-ItemProperty` validation step. A non-admin host
  is skipped at no cost.
- A new configuration check flags a domain (or fine-grained password policy) that stores passwords
  with reversible encryption, recoverable to cleartext, with native remediation and validation.
- The compliance scorecard now includes the controls ADscan verified good, where before it listed
  only the broken ones. When ADscan reads a hardening setting and observes it correctly configured (passwords not stored reversibly, a
  machine-account quota of zero, hosts that refuse SMBv1 to a live negotiate probe), the mapped
  control is marked conformant across all six frameworks with the reading as evidence. Only a
  definitive observation greens a control; a setting ADscan could not read stays "not assessed"
  rather than assumed compliant.
- Compliance reports can now map findings to the CIS Microsoft Windows Server Benchmark, selectable
  alongside ENS, NIS2, ISO 27001, DORA and PCI DSS. Each executed path or validated finding is tied
  to the specific CIS control the environment deviates from, version-aware to each affected host's
  actual Windows release (Server 2016/2019/2022/2025, Windows 10/11), and shown in both the report
  and the platform. It is presented as a technical hardening baseline, kept apart from the regulatory
  frameworks, and makes no certification claim.
- The learning mode now teaches the full technique set it executes: ADCS ESC2 through ESC17, the
  coercion and relay techniques (PetitPotam, PrinterBug, DFSCoerce, coerce-and-relay to ADCS), the
  named CVEs (Zerologon, noPac, EternalBlue, PrintNightmare), the lateral-movement and access
  techniques, the DCSync and secret-dump primitives, the ACL-abuse and delegation escalations, and
  the MSSQL escalations. Each renders a full teaching card before it runs, and on demand through the
  `explain` command: what the weakness is and why it works, the by-hand command, the MITRE ATT&CK
  mapping and detection events, a native check, and remediation. These techniques previously
  executed but taught nothing.
- Reports and the CLI now show which non-privileged accounts can reach a Tier-0 asset (a domain
  controller, an ADCS certification authority, an Exchange server) and by what means: full local
  administrator, a remote session, or a database role, with the share of the domain that holds such
  access. It distinguishes what an account is granted from what it can reach. An ordinary account
  with a path onto a domain controller stays an ordinary account, and the finding is that it can
  reach the control plane at all.
- Attack paths can now be queried to one named target from the REPL. The `attack_paths` command
  takes a `--target "Domain Admins"` flag (a group, a host, or an OU) and shows only the validated
  routes that reach that object, resolving the name to its canonical graph label and listing the
  closest objects when a target does not match, instead of returning an empty result.
- Attack-path discovery shows a pre-flight panel before it runs: the graph's node and edge scale,
  the control hubs driving the density, and whether discovery will run in sampled mode on a large,
  dense directory. A new `graph_stats` command shows the same summary on demand and `adscan ci`
  prints a one-line version. It reads the already-computed graph, so it is instant.
- Attack-path results now persist per workspace, so reopening a workspace or a fresh `adscan ci` run
  reuses the prior path set instead of recomputing the full discovery pass when nothing in the
  directory changed. The cached set is dropped the moment the graph changes, so a stale set is never
  served, and it is skipped under `--no-cache`.

### Changed

- `adscan ci` (autonomous, non-interactive scanning) is now a PRO capability. The free LITE tier
  keeps the full interactive `adscan start` workflow on every platform; automation and unattended /
  CI runs are part of PRO. `adscan ci` is no longer marked beta.
- The minimum supported Python is now 3.10 (was 3.9). Field telemetry shows no one running ADscan on
  3.9. The lowest version in use is 3.10, so the 3.9 floor was carrying maintenance cost for an
  audience that no longer exists.
- Privilege-tier classification now recognizes the full Tier 0 control-plane set consistently across
  the report and the platform, from one authored source. Group Policy Creator Owners, DnsAdmins, the
  Exchange privileged groups, the read-only Domain Controller groups, Cryptographic Operators, and
  the Certification Authority and its templates are all graded Tier 0 wherever a tier is shown, and a
  Domain Admins member is graded Tier 0 by its membership rather than by name alone. The report's
  tier legend now states why each Tier 0 group is classified there, including the groups flagged
  Tier 0 for parity with industry tooling despite no known single-step technique, and shows the exact
  tier ("Tier 0: Domain Control", "Tier 0: Escalation-capable", "Tier 1: Server / Application Admin")
  in place of a coarse "High Value" badge.
- Member servers and accounts are now tiered by what they actually do, beyond their operating system
  or group membership. A Remote Desktop or Citrix host where ordinary users log on is Tier 2; a jump
  box, hypervisor or backup agent that administers a Tier 0 asset is raised to Tier 0; a SQL,
  Exchange or SharePoint host is recognised as an application server; and an account with local
  administrator (or SQL sysadmin) rights over a Tier 1 server is itself Tier 1. Every Tier 1 verdict
  records how it was inferred, and the report states that Tier 1 is heuristic and
  customer-overridable while Tier 0 is derived deterministically.
- A credential found in a file on a share (a Group Policy Preferences password, a recovered
  SecureString, a spidered secret) is now attributed in the attack graph to the principals that can
  actually read that share, the measured share-ACL and file-NTFS read set, in place of the account
  that happened to recover it. The report and the platform now agree on who could reach the exposed
  secret whether ADscan reached it unauthenticated or with credentials. Each attribution states its
  verification level: read access confirmed live, share and file NTFS both evaluated, or share-level
  access only with the file's NTFS unverified, so an auditor sees which attributions are proven and
  which are a lead.
- The Security Assessment Report reads as one finding, rather than a tool dump, when a dense domain
  produces dozens of near-identical attack paths that share one root cause. Routes that begin the
  same way and hit the same over-broad grant are grouped, the structurally-distinct examples shown
  in full and the rest folded into a compact "Tier 0 objects reachable by this same chain" table
  (one fix closes them all). The attack-graph diagrams also draw every interchangeable pivot behind
  a finding, each colored by whether that route was proven (green), attempted (amber) or theoretical
  (grey), so the reader sees the full set of ways in without the finding list exploding.
- The free exposure report now reads as a complete assessment. The executive page leads with a
  labelled exposure figure (the share of accounts with a validated path to Tier 0) set beside the
  posture score with each figure's direction spelled out, a green "attack surface already reduced"
  callout naming the attacker avenues your own configuration already closes, and a compact Tier 0/1/2
  legend that makes the direct-versus-escalation-capable split explicit for an auditor.
- The Force Change Password finding now separates expected Exchange self-management from genuinely
  over-scoped delegation. The Exchange management groups resetting their own system mailboxes fold
  into one annotated row, the human and service accounts that matter stay itemized, and the finding
  text names the distinction, so an Exchange-aware reader no longer dismisses a real over-scoped
  grant as background noise.
- Offline mode now also skips the launcher and runtime version check, so an air-gapped run makes no
  call to PyPI or Docker Hub. `--no-update-check` now also accepts `--no-update` as an alias.
- When a bundled tool fails to start because the machine's CPU lacks the x86-64-v2 baseline NumPy 2.x
  requires (common in a VM whose hypervisor exposes a generic CPU model), the startup check and the
  credential scan now name the real cause and the fix (give the guest the host CPU, `-cpu host`) in
  place of a raw NumPy baseline traceback that reads like a broken install. Credential scanning then
  degrades cleanly as an honest coverage gap and the scan continues.

### Fixed

- The report and the writeup now quote the same attack-path total, so a report can no longer read
  "closes all 42 paths" one page from a headline of "43". Both documents lead with the one validated
  inventory figure the exposure score already uses. The recovered-secret count is reconciled the same
  way: when the krbtgt key is among the recovered secrets, both documents footnote that the count
  includes it, so the credentials table and the writeup ledger never present two different totals.
- Principal and group names now read the way a consultant writes them across the report, the writeup
  and the attack-path diagram: an account renders as `michael.wrightson` and a group as
  `Backup Operators`, in place of a shouting `MICHAEL.WRIGHTSON@CICADA.HTB` login string, a raw SID,
  or an internal placeholder, and well-known identities keep their proper names. A principal in a
  different domain still shows its domain, so a cross-forest hop stays clear.
- Remediation and verification commands in the report and the playbook now carry the environment's
  real identifiers. An `NTAccount`/`dsacls` principal is written with the real NetBIOS name (for
  example `HTB\Account Operators`) in place of an unfilled placeholder or the DNS form Windows
  rejects, and every "verify this finding independently" command uses the object's real
  sAMAccountName, distinguished name or hostname rather than the display label, so a command a
  sysadmin pastes resolves the object instead of silently matching nothing.
- The report's executive summary no longer contradicts itself. The Compromise Reach cards now add up
  to the total attack-path count shown above them, the exposure gauge matches the same
  validated-exposure figure quoted elsewhere, the candidate routes discovery evaluated are named
  separately from the deduplicated paths the report presents (so two counts never share the word
  "route"), and the page leads with a single headline figure and states why findings rated Medium in
  isolation drive a Critical posture. Every count and score is unchanged; the page now explains them.
- Attack paths whose opening step ADscan actually executed now read as partially validated (or fully
  validated when the whole chain ran) in the report and the platform, in place of merely theoretical.
  The proof of that first step was being recorded against a separate representation of the same
  account and lost when the report re-derived the path. A route with no successful step still reads
  as theoretical.
- The free exposure report no longer overstates its evidence relative to the paid report. A route to
  full domain compromise that was mapped but not walked end to end now reads "a mapped path to full
  domain compromise whose entry step is proven" rather than "a validated path", and the free and paid
  reports now derive the same headline figures from one source: the share of accounts with a path to
  Tier 0 (previously blank in the free report) and the count of attacker avenues the environment
  already closes are computed once and read by both.
- A readable share reached over a null or guest SMB session now reports its actual authorized-reader
  list, read straight from the folder's security descriptor, in place of a lower-confidence inferred
  placeholder, so findings sourced from such a share cite the real principals with measured read
  access.
- A valid computer-account credential is no longer reported as invalid when the domain controller
  enforces AES Kerberos with a non-default salt; the check derives the machine-account key correctly
  and confirms the credential over RC4/NTLM before rejecting it. The authenticated scan also no longer
  prints a raw multi-line trace when only the Kerberos ticket step fails but the scan continues over
  NTLM, and no longer implies a valid credential was rejected in that case.
- The important-port scan is far faster on large domains. It previously retried each unreachable host
  up to ten times, so a domain with many stale or powered-off computer accounts spent most of the
  scan waiting on hosts that no longer exist. It now gives up on a non-responding host after a few
  tries and caps the time spent per host, so a scan of a thousand mostly-stale hosts finishes in
  minutes instead of over an hour, with identical results on the hosts that are up. The scan stays
  gentle by default (no increased packet rate against live hosts); operators who own the network can
  opt into faster timing with the `ADSCAN_PORTSCAN_NMAP_*` variables.
- Opening and working in a workspace for a large domain is far faster. The terminal no longer stalls
  and drips output line by line while loading a directory with thousands of accounts and computers.
  The slowdown grew with the size of the domain, so the biggest environments were the worst affected;
  a large lab that took over a minute to open now opens in a couple of seconds.
- Attack-path discovery on a large or dense directory no longer exhausts memory or gets killed. The
  result cache is now bounded by actual memory rather than a blind fixed path count, and on the
  native Windows build (which has no container cgroup) discovery reads the host's real memory limit
  and free memory, so a big run stops cleanly with a clear message instead of being killed. What
  ADscan computes and serves is unchanged.
- Password cracking no longer fails when a previous cracking run is still active; each run uses its
  own session so concurrent or leftover runs do not block a new one.
- `adscan ci` and other scans no longer abort at preflight when the bundled credential-scanning tool
  is a newer build than expected; the version check now matches the shipped tool.

## [12.0.0] - 2026-09-08

### Added

- ADscan now runs natively on Windows. Alongside the Linux Docker deployment,
  there is now a self-contained Windows build that runs the engine directly, with
  no Docker, no Python install, and no launcher. A low-privilege user can drop the
  bundle on a domain-joined Windows host and run a full scan from there; port
  scanning, password cracking, DNS resolution, clock sync and host DNS all work
  without the Linux-only plumbing the Docker deployment relied on. Linux is
  unchanged and remains the default.

- Attack-path discovery now completes on very large, dense directories that
  previously returned nothing. A directory with tens of thousands of objects and a
  few heavily-connected groups used to exhaust the analysis before it produced a
  single route; ADscan now detects that shape up front and switches to a bounded
  per-target search that returns a representative, honestly-declared set of routes
  with every reachable high-value target covered, instead of stopping empty.
  Ordinary-sized directories are unaffected and still return the full set of
  routes, byte-for-byte as before.

- The report and web platform now lead remediation with the fixes that break the
  most attack paths ADscan actually executed against your domain, so the
  highest-leverage fix is what you see at the top, on every surface — the free
  report, the paid deliverable, and the platform — reading the same ranking and
  the same numbers. Each fix states how many attack paths closing it removes, a
  fix that maps to an object with no alternate route is marked as a durable fix,
  and a fix that only touches theoretically-mapped routes is worded as such and
  never claimed as executed. When route discovery was sampled on a very large
  directory the ranking says so plainly.

- On a very large directory, the report and web platform now state plainly when
  attack-path routes are a representative sample rather than every route. Every
  reachable high-value target is still covered, and the finding to track over
  time is the exposure count — how many principals can reach a high-value target
  — which stays stable across re-scans even though the individual routes shown
  may change. Ordinary-sized directories are unaffected and continue to report
  the full set of routes.

- Port scanning now runs in-process on Windows, with no nmap or Npcap needed.
  A hardened, install-nothing Windows host has no nmap binary, and a SYN scan
  there needs the Npcap driver plus admin rights that such a host will not have;
  ADscan now uses a native async TCP connect scan instead. It is paced
  conservatively by default — comparable to nmap's production-safe timing, with
  a per-host limit and automatic back-off when the network shows signs of strain
  — so it stays gentle on fragile hosts and monitored enterprise networks rather
  than scanning as fast as possible. Operators who own the network can raise the
  throughput with the `ADSCAN_PORTSCAN_CONCURRENCY` and `ADSCAN_PORTSCAN_PER_HOST`
  environment variables. Linux is unchanged and still uses nmap's SYN scan.

- Password cracking now falls back to CPU on Windows hosts with no GPU stack.
  On a hardened Windows machine there is often no OpenCL/CUDA runtime, so the
  GPU cracker cannot run at all; roast and captured-network-authentication
  hashes now crack on pure CPU instead, with the recovered credentials recorded
  the same way and the report declaring the gap honestly when no cracker is
  available. Linux behaviour is unchanged.

### Changed

- The Windows download is roughly half the size. The bundled audit password
  list is now shipped compressed and unpacked once on first use, cutting the
  executable from about 1.2 GB to around 500 MB with no change to cracking
  behaviour — the same list is used, it is just carried more efficiently.

- Domain-wide attack-path discovery now targets high-value (Tier-0) assets
  instead of every object. The all-targets domain sweep could not finish on a
  large directory and the report and execution flows never used it, so a
  production run no longer launches it silently: the CLI prints an honest note
  and shows the Tier-0 targets, and the web platform does the same for a direct
  API request.

- Bulk DNS resolution — both during attack-graph collection and when resolving
  computer hostnames ahead of the important-port scan — is now faster on large
  domains and no longer needs the external massdns binary. Names resolve
  concurrently through the DC, so the dead hosts a big network always has
  (powered-off machines, stale A records) no longer serialize their timeouts and
  stall the pass — a 5000-host benchmark measured it about three times faster
  than the previous approach with identical coverage. Removing the last massdns
  dependency also means host resolution now works on a native Windows install,
  where that binary was unavailable.

### Fixed

- AS-REP roasting and Kerberoasting attack-path steps now target the user's own
  domain in cross-forest paths, instead of roasting the wrong domain and aborting
  the path. A trusted-domain target is roasted against its own domain controller
  and realm; if that domain was never enumerated, the step now says so honestly
  rather than reporting no hashes found in the wrong domain.
- Cross-forest AD CS attacks (ESC1, ESC3, ESC4, ESC5, ESC13) now authenticate as
  the enrolling principal against that principal's own forest, instead of assuming
  the certificate authority's forest. When an owned account in one forest holds
  enrollment or CA-backup rights across a trust, its ticket is now minted at its
  home domain controller so the enrollment succeeds, rather than failing because
  the request was sent to the wrong forest's KDC. The pre-flight readiness check
  for ESC1, ESC3, ESC4, and ESC13 was fixed the same way — it no longer reports
  "no stored domain credential found" for an enrolling principal whose credential
  is stored under its own forest.
- Attack-path steps that authenticate to a target host or exercise a directory
  permission (local admin, remote desktop, remote management, database access,
  full control, write property, password resets, managed-service-account and
  computer LAPS password reads) now look up the executing account's credential
  under that account's own domain in a cross-forest path, instead of assuming
  the domain currently being enumerated. A low-privilege account in one forest
  can now correctly authenticate a step against a target it can reach through a
  trust, rather than the step failing because the credential was searched for
  in the wrong domain.
- Constrained delegation and resource-based constrained delegation (RBCD)
  attack-path steps now look up the executing account's credential under that
  account's own domain in a cross-forest path, the same fix already applied to
  host-authentication and directory-permission steps, instead of assuming the
  domain currently being enumerated.
- HasSession no longer misses a viable executor discovered from an earlier
  cross-forest AdminTo step: the search for a reusable credential now checks
  the candidate's own domain, not only the domain currently being enumerated.
- When the configured scan interface is stale or has no address, ADscan now
  switches to the interface its own route check found reaches the target
  (offering the switch interactively, adopting it automatically in unattended
  runs) instead of dead-ending on "interface has no IPv4 address" and forcing a
  manual interface change.
- CPU cracking of multi-principal roast files (AS-REP and Kerberoast captures)
  now reliably recovers the cracked passwords. The crack and the result read
  could resolve different result stores, so recovery sometimes came back empty
  even after John had cracked the hash; the two steps now share one pinned
  store, and a live crack is also read directly as a backstop.
- Password cracking on Windows now falls back to a wordlist that is actually
  present instead of failing silently. On a Windows install the large audit
  wordlist is not bundled, and cracking would run against a missing file and
  recover nothing; it now degrades to the available list (rockyou) so a roasted
  hash whose password is in that list is recovered.

- Attack-path discovery no longer aborts to zero routes on a large,
  Exchange-heavy directory when scanning from owned principals. The memory
  estimate now reflects that a path starting from a single owned principal
  affects far fewer accounts than a domain-wide analysis, instead of assuming
  the whole directory as its blast radius.
- The posture probe no longer prints red error lines for its own expected
  results. Detecting that LDAP signing or channel binding is not enforced works
  by sending a deliberately-rejected bind, and checking for LDAPS on a closed or
  filtered port produces an expected connection error — both used to surface as
  an "An error occurred" banner directly above the panel that reported the same
  outcome as a success. A genuinely unexpected probe failure is still shown.
- DC-candidate discovery now reports the ports actually open on each host, not
  the ports it scanned for. A host answering only on 53/tcp (DNS) previously
  read as though every domain-controller port was open, making it look like a
  domain controller right before the scan stalled with nothing to enumerate.

- Session recordings no longer retain an organization or host name from Kerberos
  and SQL diagnostics — a Kerberos realm (including its short single-label form)
  in service-principal-name output, or a linked server's short hostname in
  SQL Server output. Each is now pseudonymized like every other domain and host,
  and consistently, before a recording is uploaded.
- Session recordings no longer retain an IP address or subnet embedded in an
  environment-variable hint or run together with other input. An address folded
  into a variable name, or two ranges pasted with no separator between them, is
  now pseudonymized like any other address before a recording is uploaded.

- Attack-path analysis no longer shows a "contact support" error anywhere it runs
  when route discovery is bounded by available memory on a large environment — the
  interactive listing, the report, and the platform snapshot all now state the
  coverage boundary honestly (how many routes were examined and that the set is not
  exhaustive) and continue instead of stopping.
- Resuming a scan whose stored credential has since been locked or disabled now
  shows a clear "the credential is locked or disabled — save a fresh one and
  re-run" line instead of raw Kerberos and LDAP error traces.
- Setting a username or password before a domain is configured no longer crashes;
  it prints a short prompt to configure a domain first (`set domain <fqdn>`).

### Removed

## [11.3.0] - 2026-09-01

### Added

- A DCSync can now replicate just the krbtgt account. When an operator already
  controls a Domain Admin, "krbtgt only" proves full domain compromise and
  captures the golden-ticket key without pulling every account out of the
  directory — the minimal-footprint way to mark a domain owned.
- Didactic mode: ADscan now explains each attack technique as it runs, so a scan on a lab or an HTB box teaches Active Directory pentesting instead of just doing it. Before a technique executes, a teaching card shows what the attack is and why it works, the equivalent command to run it by hand with the standard tool, its MITRE ATT&CK id, and the Windows Event IDs that detect it. Three levels: a full card (default on CTF/lab workspaces), a one-line summary (default on audits), or off, set with `set explain_level off|basic|deep`. The new `explain <technique>` command shows the full card for any technique on demand without running anything (e.g. `explain kerberoasting`, `explain "ADCS ESC1"`).
- Password spraying by month/season and year for audit engagements: a new spray option tries the predictable seasonal passwords forced rotation produces (March2026, Verano2026). Picking it lets you choose the pattern (month, season, or both) and the language: ADscan infers whether the environment is English or Spanish from language-independent account signals, shows its guess, and lets you keep or change it, remembering the choice per domain so later sprays do not ask again. With domain credentials it reads each user's last password-change month and sprays their most likely seasonal password; without credentials it uses the current month and season (editable at the prompt). Only Word+Year forms are tried, no trailing symbols, one attempt per account, inside the same lockout safety rules as every other spray. In an unattended `adscan ci` run the month and the season passes now both run. Configurable and skippable via the `month_season` spray strategy in the scan config.
- Reports and the web platform now include a "Verify this finding independently" block on each attack step, so the client can confirm a finding by hand and rule out a false positive. Each block gives a native Windows/PowerShell check (Get-ADUser, Get-Acl, dsacls, certutil) and a Linux/pentester equivalent, starting with the highest-volume techniques (Kerberoasting, AS-REP Roasting, DCSync, ADCS ESC1, and the GenericAll/GenericWrite/WriteDACL/WriteOwner ACL family). The Linux commands carry the environment's real domain controller IP and domain name instead of placeholders, so they are paste-and-run; credentials are never filled in for you. In the web platform each command has a one-click copy button.
- Attack paths now cross domain and forest boundaries. A workspace with more than one domain is analysed as one unified graph, so a low-privilege principal in one domain that can act on an object in another (through a foreign ACL, a group membership across a trust, a child-to-parent relationship, or a cross-organization TGT-delegation trust) yields a single end-to-end route that terminates in the domain it actually reaches. Same-named accounts across domains (administrator, guest, krbtgt) stay distinct, and single-domain workspaces are unchanged.
- After compromising one domain, ADscan now escalates into another on its own when a trust allows it. Two routes ship: from a compromised trusted forest into the trusting forest across a cross-organization TGT-delegation trust, and from a compromised child domain up to its forest root (RaiseChild). Each fires only when its trust condition holds. A successful escalation compromises the reached domain and runs its own post-compromise, so a foothold in one forest can carry through to full compromise of a forest that trusts it. Both routes are drawn on the attack graph and reported with native remediation.
- Cross-forest Kerberoasting and AS-REP Roasting routes now appear in multi-domain analysis: an authenticated principal in one forest can roast a service or no-preauth account in another domain across a trust, and that end-to-end route surfaces. The ADCS web-enrollment relay routes (ESC8/ESC11) surface across a trust for the same reason.
- Plaintext credentials left in an account's directory description or info attribute are now a validated attack step in the deliverable, not just a side finding: ADscan reads the attribute over LDAP, recovers the credential, and verifies a working login. The route also crosses forest boundaries.

### Changed

- A domain is reported as compromised once ADscan proves control of a Domain
  Admin, not only after the full krbtgt hash dump, so a validated Domain Admin
  takeover no longer shows as "not compromised" when the operator declines the
  full credential extraction.
- A DCSync now defaults to replicating the whole directory, so an unattended run
  performs the full domain password audit the cracking pipeline is built for;
  "krbtgt only" or a specific account narrows it.
- Child-to-forest-root escalation (RaiseChild) now lets you choose what to
  replicate from the forest root — the full directory, krbtgt only, or a specific
  administrator — instead of always pulling just krbtgt and Administrator, and
  marks the forest root compromised on proven Domain Admin control.
- The long "Choose Scan Type" explainer at the start of an unauthenticated scan now shows once and then steps aside on later scans; the quick "Do you have domain credentials?" question still appears every time. Non-interactive runs skip the explainer entirely.
- Password spraying now shows how ADscan keeps accounts safe: before an authenticated spray it states that it reads the domain lockout policy and each account's failed-password count, skips accounts near the threshold, holds back a safety margin, and limits itself to one attempt per account; before an unauthenticated spray, where the threshold can't be read, it surfaces the wait-between-attempts caution at the decision point. The custom-password prompt now shows a few example patterns to try.
- Attack-path computation is much faster on large directories. Work shared across routes with identical inputs (the path-status roll-up, per-step remediation, and blast-radius annotation) cuts a domain-wide run on a directory with tens of thousands of accounts and fifteen thousand routes from about a minute to about ten seconds, with identical results.
- The credential-replication panel now shows recovered computer accounts in their own row type, badged and counted separately (`5 users · 2 machine accounts`), so machine-account key material is visible without inflating the login count or reading as accounts to spray. They stay out of the deliverable's per-account detail and out of password cracking.
- Exception tracebacks now reach the sanitized session diagnostics recording, so a failure that shows the operator only a generic message can still be diagnosed afterward. The terminal is unchanged: full tracebacks stay on screen only under `--debug`.

### Fixed

- A targeted Kerberoasting attack-path step now roasts only the account it
  targets. Previously a step aimed at one service account requested service
  tickets for every account with a service principal name in the domain, so a
  step to roast one user pulled hashes for unrelated accounts and generated far
  more directory-service alerts than the step called for.

- The krbtgt (KDC service) account is now recognized as non-loginable by design:
  ADscan no longer tries to log-on-verify it or generate a ticket for it after
  extracting its hash — operations that always fail for that account — so a run
  no longer prints a spurious "locked out" verdict or ticket-generation error.
  Its hash is retained for offline ticket forging, and genuinely locked-versus-
  disabled accounts are now classified correctly instead of everything revoked
  being labelled "locked".

- In a multi-domain workspace, selecting a cross-domain attack path from a single domain's view now lets you execute it when the starting principal is one you own in another in-scope domain, instead of refusing with an "unsupported" message. Execution is now offered consistently whether the path is opened from a per-domain list or the combined cross-domain view; the set of discovered paths is unchanged.
- Attack paths in a multi-domain scan are now shown once per domain and can be executed directly from that view. Previously each per-domain list was display-only and execution was deferred to a separate cross-domain pass that computed just one domain and missed most routes; the unified per-domain flow keeps every route, shows each unique path once, and lets you run it where you see it.
- Attack-path discovery on a very large or densely connected directory now stops with a stated coverage boundary if it would exhaust memory mid-computation, instead of being killed by the operating system with no result. A directory that fits in memory is unaffected and its coverage is unchanged.

- A proven foothold on a host now carries into the next step of the same attack path. When an earlier step confirmed local admin on a server, the follow-up credential dump on that server runs to completion instead of stopping with a contradictory "this host is not yet compromised" message. A database-only session, or an access step that was never confirmed, still does not carry a foothold forward.
- An attack path from a compromised child domain to the forest root now runs to completion. ADscan forges the inter-realm ticket, reuses the child krbtgt key it already extracted rather than replicating it a second time, follows the cross-realm trust to the forest root, and replicates it — so a chain from a child-domain foothold to full forest compromise completes end to end instead of stopping partway with a directory-replication error.
- A credential-replication step (DCSync) and the credential-dump steps now run whenever ADscan already holds material that reaches the host, instead of stopping with a "not yet compromised" message. A delegation ticket minted earlier in the path, an owned domain controller's own machine account, or a proven foothold on the host each let the step proceed, so a chain like AllowedToDelegate then DCSync now replicates the domain to the end. A step that would modify the directory still runs only as a principal you actually control.
- Credential-template escalation findings (ESC1, ESC2, ESC3, ESC6, ESC9, ESC13, ESC14, ESC15) are now reported only for templates an enterprise CA actually publishes, so a vulnerable-by-configuration template that no CA issues no longer appears as an executable path to domain compromise that fails at request time. A policy-linked ESC13 finding on a template that grants no client authentication is also dropped.
- Attack-path discovery no longer returns zero routes on a large directory that fits in memory. A pre-emptive memory check was over-estimating a run's needs by roughly eleven times and aborting before any route was computed; the estimate is recalibrated, so these runs complete and report their real routes, while a genuinely oversized run is still stopped cleanly with a stated coverage boundary.
- Multi-domain analysis no longer invents impossible cross-domain routes. Built-in groups identical by identifier in every domain (such as `Administrators`) were collapsed into one node, making one domain's replication rights appear to reach another. Each domain's built-in groups are now distinct; genuinely global principals (Everyone, Authenticated Users) and real cross-domain techniques are unchanged.
- Credential replication now keeps the Kerberos keys of computer accounts, so the escalation steps that need a machine's own key (cross-forest TGT-delegation, resource-based constrained delegation, silver tickets, shadow credentials) run instead of dead-ending. The keys are used only as Kerberos key material; computer accounts never enter the credential list or the cracking queue.
- The CVE scanner targets a domain controller by its resolved hostname instead of its IP for Kerberos, so an authenticated scan across a forest trust no longer prints repeated "logon denied" errors for a controller in another domain. A controller the scan credential cannot authenticate to is skipped with a clear cross-domain note.
- Reading a certificate authority's security settings without CA-admin rights is now handled quietly. An ordinary account lacking those rights triggered an alarming red error with no cause after the colon on an otherwise-successful scan; that expected answer is now recorded as a routine skip.
- Unattended scans of a hardened directory with no anonymous access now try to detect the real username convention, or reuse one already found this run, before falling back to a generic name list, instead of blind-guessing common names and confirming nobody. The strategy is chosen on effectiveness and no longer depends on the workspace type.
- Kerberos username enumeration no longer loops back to the start after it finishes. Once the automatic sweep confirms users, ADscan remembers the detected format and offers one clear next step (exploit with the confirmed users, widen the list using that format, or stop) instead of a prompt that could silently restart the same multi-hour sweep.
- Environment configuration set on the host now reaches the containerized scan. Any `ADSCAN_*` variable an operator exports (attack-path tuning, cache sizes, depth limits, diagnostic toggles) is forwarded in, where before only a fixed subset was, so a documented setting could appear to have no effect.
- Session recordings now show a single, consistent masked name for each domain instead of several different masks for the same one, so a recording can be reviewed without ambiguity. The masking is unchanged: deterministic, per-install, non-reversible, with no additional data recorded.
- Typing `cves <domain>` in the shell now scans that domain instead of returning "unknown subcommand", the same way the other exploration commands accept a domain name.
- A PRO scan started without a partner tag is now refused on the host before the scan container starts, and the in-container check fails fast before the startup preflight rather than after it, so the operator no longer waits through the full tool-and-browser check to be told a one-line tag is missing. Passing `--partner-tag`, or having set it once, is unaffected.

### Removed

## [11.2.0] - 2026-08-21

### Added

- Optional `--dns-server` for segmented networks where the AD-zone DNS server is a separate host from the domain controller. It feeds name resolution only, and every resolution the scan needs follows it: domain and PDC-hostname discovery, host and CA names during SMB and ADCS enrollment, the Kerberos SPN lookup that keeps a scan on Kerberos instead of silently degrading to NTLM, cross-forest trust resolution, and the network-preflight DNS check. `--dc-ip` stays the authentication and enumeration target, and omitting `--dns-server` behaves exactly as before. Available on `adscan ci`, `adscan execute`, `adscan doctor`, the web connection check, and offered interactively when the DC does not answer DNS on port 53.
- Range discovery now finds a separate DNS server on its own when a scan starts from a host range instead of a known domain. When the domain controller does not answer DNS on port 53 and the same sweep saw a host that serves DNS but is not itself a controller, `adscan start` offers that host as the pre-filled default for the DNS-server prompt, and an unattended scan adopts it automatically only when it is the single such host on the range and it actually resolves the domain zone. The controller stays the authentication and enumeration target; the detected host is used only to resolve names.

### Fixed

- A Force Change Password step against a user now runs unattended in a CTF scan as intended. A second, hidden confirmation still defaulted to skip, so an unattended CTF run reset nothing and reported the step as not executed. Consent is now a single confirmation, so a CTF scan resets the user and continues the path while an audit scan still requires an explicit operator opt-in. Resetting a computer or machine account password stays refused outright in every mode.

## [11.1.0] - 2026-08-10

### Added

- ADscan now carries a cross-forest compromise all the way through. A forest trust that re-enables cross-organization Kerberos ticket delegation is identified and drawn as an escalation route, so when a trusted forest is compromised the route continues across the boundary into the trusting forest — the two forests read as the one blast radius that setting removes the protection against, with remediation to disable the delegation. Reaching SYSTEM on a trusted or foreign domain's controller through a pivot (for example an MSSQL linked-server chain into another forest) now surfaces the resulting directory replication as a coupled step, so the path terminates at the trusted domain that was compromised rather than stopping short at its controller.
- On a large directory ADscan offers a choice before the long SMB host-enrichment sweep instead of running it silently for hours. The identity graph (users, groups, computers, ACLs, ADCS, trusts) finishes in minutes and attack paths can be computed from it right away; the deeper per-host pass across tens of thousands of hosts is what takes time. When the reachable host count is large, an interactive run states the real numbers, shows an approximate time for each scope, and lets the operator enrich the recommended set, a number of hosts they choose, everything, or skip enrichment and compute paths now; an unattended scan honours the host cap set in the web UI or scan config. Whichever scope is chosen, the report and platform state exactly how many hosts were enriched of the reachable total, so a partial sweep is never presented as complete.
- Both reports and the platform now state how many accounts already hold Tier 0 privilege by group membership, beside the count that reach it through an attack path. The two answer different questions — whether you have tiering at all, and whether the tiering you have holds — and the second figure excludes the already-privileged accounts, which is only defensible while the first is printed next to it. Where a quarter or more of the directory already holds the control plane, that reading takes the headline: forty domain administrators in a hundred accounts do not need a route.

### Changed

- Trust relationships are now always mapped, and a separate choice governs which domains get collected. Mapping the trust graph is cheap and useful on its own, so an operator can see it without collecting a forest they are not authorized to touch. Which domains ADscan then collects follows the engagement type: a CTF scan collects every reachable domain, including a trusted forest a pivot just unlocked, and carries a cross-forest escalation through to the end unattended; an audit scan stays on the origin domain, since collecting a trusted forest is often outside the agreed legal scope. An interactive run pre-selects the newly-unlocked domains for the operator to decide. The default is overridable per scan (the web scan-setup domain-enumeration policy, or the `ADSCAN_TRUST_SCOPE` environment variable set to `all` or `origin`).
- Executing a Force Change Password step against a user now follows the engagement type when a scan runs unattended: a CTF scan resets the target and continues the attack path automatically, while an audit scan skips the reset unless an operator explicitly approves it, because changing a real user's password is irreversible and disruptive. Resetting a computer or machine account password is still refused outright in every mode, before any prompt.
- The MSSQL SYSTEM-escalation follow-up and the HasSession exploitation step now offer the same choice: mint a fresh privileged account, or elevate an account you already control. Both also stop assuming the elevation target is always a Domain Controller — HasSession's escalation used to add the new account to Domain Admins even on an ordinary member server; it now elevates to that host's own local Administrators group instead, and says so. At workspace exit, ADscan asks whether to delete an account it created during the MSSQL follow-up (default: yes); declining records the exact command to remove it later, so nothing is silently deleted or left behind. An account you already owned is never touched.

### Fixed

- Guest SMB share enumeration works against hardened, modern domain controllers. On a controller that enforces SMB signing and enables the Guest account (Windows Server 2022/2025), a guest session was seen in reconnaissance but then failed with "Connection closed" the moment the access probe read the shares, because the session was being encrypted where a guest session may not be. The connection now recognises a controller-granted guest or anonymous session and stops encrypting it, so the access a guest or anonymous caller genuinely has is enumerated.
- Credentials stored inside tables in Word, Excel and PDF documents on shares are now detected. A password in a table cell used to be read in isolation from its label cell in the next column, so a `Password | R3dT3am@Acc3ss#01` row was scanned as an anonymous token and dropped; the tables are now reconstructed into labelled `key: value` text before scanning, so a value pairs with its column header. This applies wherever ADscan reads documents for credentials — SMB shares, WinRM and MSSQL loot, and spidering — and files without tables are unaffected in speed.
- Kerberos-authenticated coercion no longer fails to start. The native SMB connection factory built a Kerberos credential with a mis-named argument, so every coercion or relay authenticating over Kerberos raised an internal error before it could send a request — the path the cross-forest ticket-capture escalation depends on.
- A scan of a large directory could freeze indefinitely while enriching hosts over SMB — draining a few hundred hosts, then stalling for hours until interrupted. Two unbounded operations are now bounded: closing a host's SMB connection had no time limit of its own, so a host that hung the close held its worker permanently; and the periodic mid-scan checkpoint wrote the partial graph to disk on the thread that drives every host, so a slow write froze the whole sweep. The teardown is now capped and the checkpoint runs off that thread, so a single stuck host is abandoned and the run continues.
- Attack-path discovery on a very large directory now stops cleanly and says what to do, instead of being killed for running out of memory. The analysis measures the memory it will need against the ceiling that actually applies (the container's, not the host's) and, when the two cannot be reconciled, stops before the fatal step and tells the operator to raise the memory or free what another workload holds. A bounded run is declared plainly: the report and platform state how many candidate routes were evaluated and that the set is not exhaustive.
- Pressing Ctrl+C during a long SMB host-enrichment sweep now stops the sweep and asks what to do next — continue enriching the remaining hosts, stop and continue with the hosts already collected, or exit. It can no longer abort the scan by accident however many times the key is pressed, since exiting is a deliberate menu choice; a run that has already taken hours can no longer be lost to a panicked keypress. Returning to a workspace whose enrichment was stopped early now resumes from where it left off and says so, instead of silently re-scanning every host; re-scanning from scratch stays available as an explicit opt-out.
- CVE checks preflight the port each check actually needs before connecting. Selecting every host used to connect to each one for each applicable check with no reachability preflight, so unreachable hosts each produced a per-host timeout — one audit surfaced 42 as identical "contact support" lines. Each check now declares its transport's port (135 for the RPC endpoint mapper, 88 for the Kerberos-based checks, 445 for SMB, 636/389 for LDAP), the sweep probes once up front, and a host that does not answer is recorded as not evaluated for that check — a stated data gap, never reported as not vulnerable.
- The certificate-services checks no longer report an attack as absent when the only problem was resolving the certificate authority's name. Where the domain controller's DNS could not resolve a member CA's hostname, the CA-security and web-enrollment probes gave up and the web-enrollment relay avenue (ESC8) read as "not present" — a silent false negative that hid a real, exploitable path on every affected authority. ADscan now recovers the authority's reachable address from what the scan already learned and connects on it, keeping the hostname for authentication. Where the host genuinely cannot be reached, ESC8 is reported as unverified rather than absent.
- A directory-replication (DCSync) run that recovers nothing now names the cause the domain controller actually returned, instead of always reading as a permissions problem. Replicating a domain reached across a forest trust no longer stalls on a prompt for the account to target when that domain was never enumerated on its own — it falls back to the domain's built-in Administrator so an unattended run continues, and an interactive run can still override. A confirmed vulnerability that grants domain compromise now reliably lands on the attack graph: the vulnerability catalog is checked against the graph's recorded techniques before a scan starts rather than mid-run, and the operator no longer sees a generic error with internal detail printed alongside it.
- A confirmed SYSTEM escalation on a Domain Controller via an MSSQL linked-server chain no longer reports zero domain compromise. The temporary account ADscan mints to prove the escalation was deleted before later steps had finished using it, and on a cross-forest chain it could be placed in the target's local administrators instead of Domain Admins — both silently discarded a proven full-domain compromise. ADscan now attempts directory replication directly from that SYSTEM session (with a registry-based fallback when the replication port is unreachable through a pivot), and no longer depends on an inconclusive admin-group membership check to do so, since the controller's own machine account already carries the rights.
- Report and platform diagrams now read as one consistent, legible system. A node's shape states what an object is and nothing else, resolved once across the whole document, so the same principal no longer changes shape between figures; where a route begins is drawn as a ring around that shape rather than a competing shape. Every one of a directory's object kinds — groups, machines, containers, certificate templates, group policy objects, organisational units — has its own shape and its own line in a key drawn beside each diagram, instead of a fallback style the key attributed to something else. A route's outcome is coloured from the same classification its label and counts come from (red for full domain compromise, amber for a Tier 0 foothold with control unproven, a dark neutral for a route that only advances, green for an avenue the client's configuration already closes), and the four are separated by weight as well as hue so a greyscale print does not read a route that merely advances as one that arrived. Steps that begin and end on the same machine are stated inside that object rather than drawn as an arrow leaving and re-entering it, so a route's arrows match its step count. Labels no longer shrink below print size on long routes, and the platform's graph is corrected the same way.
- The Attack Path Analysis section explains each technique once instead of once per route. Attack paths overlap heavily, so the same explanation and remediation were reprinted at every occurrence — on one example directory, 134 steps drew on 18 techniques across 49 pages of a 101-page report. Techniques are now set out once ahead of the routes, ordered so the one carrying the most routes is read first, and each step still names the principals and targets it applies to; the same section is now 31 pages of an 80-page report.
- The report's figures now agree with each other and count the right population. The blast-radius figure counts the ordinary (non-administrative) accounts the assessment actually resolved rather than rounding a broad-group path up to the whole directory, so an example workspace that read "10 of 10 domain users" now reads "6 of 6 ordinary domain users have a validated path to full domain compromise", states how many routes were executed end to end, and names any account with no route — and excluding accounts that already hold domain control stops the figure trending to 100% whatever the environment. The free and paid reports and the platform now lead with the same non-administrative figure. Group managed service accounts are left out of the exposure figures, since their password is a value the controller rotates and cannot be exposed the way that figure measures; their real exposure is still reported as its own finding. The executive page distinguishes its exposure score from its share-of-accounts figure, states the population its evidence split breaks down, and fits one printed sheet.
- Remediation for the two broadest directory permissions tells a system administrator how to remove them. Full-control and write access over an object each carried advice that mostly described how to watch the abuse; both now name the object, give the commands that list and delete the offending entry, state what the listing shows before and after, and say what to grant back so the delegation keeps working. Attack-path steps that start from a principal already inside the Tier 0 control plane no longer tell the client to dismantle their directory (remove Domain Admins from BUILTIN\Administrators, and the like) — those steps stay visible in the chain but say the relationship is by design and point at the earlier step where the exposure actually is.
- Every affected asset is labelled with the kind of object it actually is. The machine-readable appendix a GRC tool imports had filed workstations and service accounts as hosts, a domain controller as a user, and every group as an account; finding narratives introduced domain controllers as "affected account: 192.168.180.12". Types now come from the directory rather than the shape of the name, and the report's asset list, its prose and the appendix agree on both type and name. The AD Control Coverage Report also lists every control the assessment tested (it reported three of twenty-two) and states the actual check behind each — the attribute read, the protocol version negotiated, the template flag compared — with the compliance clauses it bears on.
- The MITRE ATT&CK Navigator layer bundled with the Client Deliverable Kit now contains the techniques the assessment exercised; it shipped empty. The ATT&CK kill-chain paragraph no longer says the assessment "confirmed" every route to full domain compromise, stating instead how many were identified and how many were walked end to end. Each compliance control states its attack-chain count against the assessment total ("24 of the 30 attack chains identified") so the figure cannot be read as a rival total, and the same wording reaches the platform.
- Several report and playbook details are corrected: a domain that never expires passwords is reported as such rather than as a `37201`-day measurement (in the platform too, now counted as a baseline failure); playbook remediation commands name the client's own domain rather than a documentation placeholder; the Technical Findings section explains that its severity chip and its ADscan Priority are two different scores; and a free-report containment instruction no longer breaks across a page from its heading.
- `adscan execute` no longer mistakes a verb's own argument for the domain. Passing the domain with `-d` and then the scope after `--` — `adscan execute attack_paths -d corp.local -- owned`, the form the help advertises — forwarded only `owned` to the verb, which read it as the domain name. Every verb taking the domain first now receives it whether or not you repeat it. A re-run that finds nothing to execute now names the earlier outcomes that made each path skip and gives the command that clears them, and the path table's readiness column is renamed "Cred" (it reports whether a usable credential was found, nothing else).
- SMB path checks report the directory-listing rights the account genuinely has (the probe called a method the SMB library does not expose, so every result recorded "cannot list this directory"), which also unblocks reading the user folders that exist on disk instead of guessing profile paths. RDP login checks account for every host they test, skipping Kerberos when no key distribution centre is reachable rather than abandoning the host. And the session summary no longer counts the credential you supplied as one ADscan obtained.
- A domain with no certificate services no longer prints a run of red errors during collection. The certificate-services containers on such a domain return the directory's ordinary "no such object" answer, which was surfaced as a failure; it is now a single quiet "no certificate services in this domain" line, while a genuine failure to read the containers still surfaces in full. A trusted domain reached across a forest trust also no longer reads as an anonymous scan — the per-phase panels now show the credential actually in use (the domain the operator authenticated to) rather than `Username: N/A`.
- A missing password-cracking corpus no longer aborts a scan. The startup check treated the audit wordlist as mandatory and denied collection, attack paths and the report over a file none of them read, while the cracking subsystem itself had always skipped an absent wordlist. The check now warns, and the report declares the narrower cracking: an account absent from the recovered-credentials list is stated as untested rather than left to read as proof its password held.

### Security

- Session recordings uploaded to ADscan can no longer carry a host's short NetBIOS name, your domain's own short name, a certificate authority name built from either, a named database instance, or a domain identifier in its binary form. Hosts are registered with the sanitiser as the scan discovers them rather than only from a file the first run has not written yet, and a name is masked wherever the directory composes one (as `HOST$`, as `NAME-CA`, and in a child domain of a forest). Recordings only leave your machine when telemetry is enabled, which is the default on the free and PRO tiers only.

## [11.0.0] - 2026-08-03

### Added

- `generate_report` writes a free exposure report from your own scan, as a self-contained HTML file and as a paginated A4 PDF. It leads with the finding load, the paths to full domain compromise, and the techniques carrying the most paths. An audit-mode scan writes it without being asked. Compliance mapping, per-finding remediation and your own branding stay in PRO.
- ADscan executes AD CS ESC5 end to end: backing up the certification authority's private key, forging a certificate offline, and authenticating with it. It runs from the CA host's own machine account as well as from a recovered local-administrator password, and reports the copied key and the forged certificate as items only a CA key rotation can remediate.
- The report cover carries your client's logo beside the ADscan mark, in the free report and the paid one. Give `adscan deliver --client-logo` or `adscan ci --client-logo` a PNG, SVG or JPG, or pick one interactively; it is embedded in the document and reused on later runs. The platform offers the same choice when you create a scan.
- Both reports open the remediation plan with what the proven compromise obliges: reset krbtgt twice with replication completing in between, rotate the accounts whose secrets were recovered, revoke the certificate your CA issued during testing. The block appears only where the engagement reached those outcomes.
- Executing a collapsed attack path lets you choose which of the interchangeable accounts to target: several at once for a roast or a spray, one for a step that succeeds outright. An unattended run picks the strongest candidate without pausing.
- `writeup` saves the mechanical two thirds of a lab writeup while the evidence is still on disk: the ports, the directory contents, the chain as an editable mermaid diagram, every step with its outcome, timestamp and credential provenance, the flags, the dead ends. The analysis it is judged on is left as marked placeholders. Lab and CTF scans write it on their own; nothing is uploaded.
- Service accounts carrying an HTTP SPN are flagged as a Kerberos web-application relay and coercion surface, with native remediation guidance in the report and the platform.
- `COVERAGE.md` lists every Active Directory technique ADscan implements, each mapped to MITRE ATT&CK and marked as executed, detected, or declined for safety. It is generated from the product catalog, so it cannot drift from the tool.
- The Enterprise platform plots exposure across a workspace's scans and compares any two, listing the findings and attack paths that appeared, closed, or carried over.
- The optional end-of-session question now names the channels people actually arrive through and takes a free-text answer; a later session asks what kind of work you do. One question per session, and none on an unattended or air-gapped run.

### Changed

- Attack paths identical except for which account sits in the middle collapse into one finding that names and counts the interchangeable accounts. A 774-host audit produced a 200-page report dominated by fifty near-duplicate rows that were one decision. A cracked account keeps its proven status inside the collapsed row.
- Attack-path steps that already ran can be executed again from the step selector, labelled with their previous outcome and behind a confirmation that defaults to No. Reviewing which steps are runnable no longer prompts for an account on every step, and an unattended run never re-executes a proven step.
- Attack-path computation on large environments is much faster and finds the same paths. On a simulated 8,000-user domain, the step that works out who each path affects went from about 225 seconds to under two.
- The share credential hunt and the attack-path discovery phase show live progress. Both can run for hours behind nothing but an elapsed counter, which made the tool look frozen. Unattended runs print plain lines instead of a panel.
- The free exposure report is redrawn on the same design as the paid one, so it reads as the same product rather than a dashboard export. Its headline is labelled "Posture score" with "higher is safer" beside it, and attack-path steps lead with the plain-language technique and the object involved instead of a raw permission token.
- The certificate-authority key-theft technique is called AD CS ESC5 (Vulnerable PKI Object Access Control) throughout the CLI, the reports and the platform, replacing the older "GoldenCert" label.
- The `Scan complete` panel says what `deliver` will ask you and what it costs before you run it, and stays quiet after a scan that collected nothing.

### Fixed

- The free report records the findings behind the attack paths it prints. A free scan of a domain with exploitable certificate templates, noPac, PrintNightmare or readable LAPS recorded none of them, so the cover read `0 critical` beside paths exploited to full domain compromise. A proven step is also no longer dropped when its target was named by IP where the graph knew it by name, which could leave a chain ADscan had walked end to end reporting no attack paths at all.
- Findings name the objects they affect: the accounts, the hosts by name and address, the shares and files, the certificate templates and the issuing authority. Twenty-nine of them, among them noPac, shadow credentials and the LAPS coverage gap, named the domain instead. Both tiers resolve assets through one implementation, so they cannot disagree.
- A step granted through a group is executed by an account that is actually in that group, or not at all. ADscan had been falling back to whichever credential it captured first, and for local-admin, RDP, WinRM and SQL steps an unrelated account's own access to the host would make the step pass — so the report claimed the group grants access where nothing of the kind had been tested. A step whose source account you do not control is now locked, with the reason.
- Several findings that were never real are gone. `krbtgt`'s stock description read as a leaked password on every domain, and the remediation would have invalidated every Kerberos ticket in the domain. ESC13 was raised wherever a template carried an issuance policy, even with no group linked to it and so nothing to abuse. Group Managed Service Accounts were listed as roasting targets although their passwords are machine-managed. And text that merely resembles a password was called a confirmed disclosure before anything had tried it.
- A control the scan found clean is no longer also reported as an open weakness. An SMBv1 audit printing "No SMBv1 exposure detected" still produced a confirmed finding that travelled the whole deliverable; the obsolete-OS, stale-account and LDAP-signing audits had the same fault. A weakness two checks observe is reported once, at the higher severity, and all three documents state the same total.
- Directory replication is recorded as proof on the one permission it actually used. Marking every principal holding replication rights as having performed it turned one event into several and credited steps to accounts no credential was ever used for. That permission is still reported, as identified from configuration rather than demonstrated.
- An attack avenue closed by your own configuration is no longer also billed as a confirmed critical finding, and its path is view-only rather than offered for execution. One document credited the hardening in its attack-path section and charged for it twice in its findings list.
- The counts in a report reconcile with its own legend. The executive headline counted avenues the configuration already closes and routes ADscan had no surface to walk, reading 25 paths where 14 were actionable; chains with steps run against the live environment were filed under configuration analysis; and a domain reached over a trust and never enumerated was counted as scope, which now reads "1 assessed · 2 discovered". The end-of-scan panel quotes the report's figures instead of counting graph permutations.
- The compliance annexes carry the evidence the assessment produced and score it the way the rest of the report does. Seventeen findings reached no NIS2, DORA or ENS control, so all three printed "No major non-conformities identified" in a document that proved domain compromise on the same pages, and ten findings including all nine criticals carried one score in the findings and another in the annex. A score is called CVSS only where a published Base vector exists to recompute it from.
- The AD Control Coverage Report has something to attest after a credentialled scan: clean results were discarded rather than recorded, so it arrived empty on the most common engagement shape. It also lists the controls it found weak, and is left out of the kit when there is nothing to attest.
- A host that answers on one network interface and not another is reached on the one that works, chosen by probing the port the connection will use. A server advertising an internal-only address alongside a routable one could be reported offline and its attack path abandoned, on roughly one run in three. This covers the SQL Server chain through to SYSTEM.
- Recovered credentials are filed under the account and host they belong to. A machine account from an LSA dump was stored under the domain controller's name, a gMSA secret under the registry key naming the service, and a legacy LAPS password under the computer name, where it failed its own logon check and was discarded. A local credential is no longer handed to the next step as the domain account of the same name.
- A credential that cannot be verified is kept and reported as unverified rather than discarded as wrong, and every technique that reached an account is recorded with the Kerberos key material it carries. The first route used to claim the account and the rest were dropped, so on a domain enforcing AES the pass-the-key routes quietly stopped being available.
- An expired Kerberos ticket no longer kills an attack step. Every authenticated channel checks the ticket before it connects and re-mints it for the same account; a ticket whose privilege lives in the ticket itself is used exactly as issued.
- Switching domains could destroy a workspace's stored credentials: loading a domain's point-in-time snapshot emptied the credential store, and the next routine save wrote that empty store over the workspace file, losing every password, hash and ticket captured for the engagement.
- Session recordings uploaded to ADscan can no longer carry your client's domain name, a domain controller's hostname, your certificate authority's common name, IPv6 addresses, or key material split across a terminal line wrap. Recordings only leave your machine when telemetry is enabled, which is the default on the free and PRO tiers only.
- Leaving telemetry on no longer slows a scan: events were sent on the thread doing the work and waited for a reply, piling into minutes on a large environment, and now go in the background. `set telemetry off` is per-workspace again, `set telemetry off global` sets the operator-wide default, and `adscan start` accepts `--no-telemetry` and `--offline`. What is sent, and the scrubbing applied before it leaves your machine, are unchanged.
- Neither report issues an all-clear it cannot support. A workspace's first run reported that nothing had been changed on runs that created machine accounts, modified certificate templates and reset passwords. Where the record of those changes cannot be read, both documents now say so.
- A certificate your CA issues while ADscan proves an ADCS path is disclosed with its serial, request id, template, CA and expiry, and a native `certutil` procedure to revoke it — printed at the page's full width, since a 40-character serial broken across lines produced a failed revoke and a certificate that keeps authenticating as a domain administrator. Directory changes are named in plain English rather than internal identifiers.
- The remediation ranking decides what a client can actually change, per group membership and per permission holder rather than per technique. Built-in nesting that cannot be removed is excluded, routes the configuration already closes or that were never assessed no longer inflate a fix's count — 21 paths claimed where 12 are open — and priorities read "Certificate Mapping Abuse (ADCS ESC9)" instead of "Adcsesc9".
- The paid deliverable no longer prints internal engineering notes in the client's PDF, and the line about deliberately not executing a step to spare a production host is reserved for the steps ADscan genuinely refuses on safety grounds. Everything else states that it was identified from configuration and not exercised.
- The Privilege Blast Radius table matches the tier glossary six pages earlier, where DnsAdmins had been listed under "Tier 2: Standard" and Domain Admins under "Tier 0: Escalation-capable". The reports also render in the product's own typefaces and carry the ADscan mark on the cover, the ATT&CK matrix fits its page, the kill-chain page has no column of empty boxes, and the free report's PDF prints to the edge of the sheet.
- `writeup` builds its chain from the steps the run actually proved, in the order a reader follows them, keeps the failure history on a step that eventually worked, records what was changed in the directory from the rollback ledger, and runs on a workspace that has a scan but no report. Both reports and `writeup` recompute attack paths the same way, so one workspace always produces the same document.
- Reaching SYSTEM through MSSQL on a domain controller continues into a coupled DCSync step, so the path ends at domain compromise rather than at a foothold; on a member server it does not. MSSQL discovery also seeds targets from `MSSQLSvc` service accounts and from hosts a pivot confirmed listening, so an instance on a filtered port is attempted rather than skipped.
- `adscan check --fix` is accepted instead of rejected by the host command, `adscan check` reports the memory actually free and stops a run below 1 GB unless you pass `--allow-low-memory`, `adscan update` closes with an outcome instead of silence and upgrades a launcher installed with `uv tool install`, and `--partner-tag` activates PRO from the command line. `adscan execute` gained the read-only `users` verb and suggests the closest verb when you mistype one.
- `adscan ci` reports the scope it scanned and exits when domain discovery finds no controllers, instead of rescanning the same range indefinitely. Ctrl+C is reported as a partial scan listing what was captured; a domain scanned twice in one workspace stays initialized; the host range offered for discovery comes from your DC or your own interface rather than a fixed `10.10.10.0/24`; and a lab scan that meets its objective early is recorded as finished rather than offering to resume.
- Clearer output on a normal run. SMB collection collapses per-host access-denied errors into one line on large estates, a forest without the LAPS schema extension is asked once rather than on every object, the certificate-authority check reports "not permitted" instead of an error when the account lacks CA rights, and a password crack that hits its time limit names the cap it stopped at instead of reporting that it recovered nothing. File paths in panels and under `--debug` point at `~/.adscan` on your own machine rather than the container's `/opt/adscan`.

### Removed

- The `domain` command group — `domain select`, `domain create`, `domain delete`, `domain show` — is gone. The verb was already disabled in the shell, nothing else reached it, and its selection path was the one that could destroy a workspace's credentials. Workspace and domain context is set by `workspace select` and by the scan flow.

## [10.1.0] - 2026-07-24

### Added

- SQL Server attack coverage: linked-server lateral movement across domain and forest trusts, automated command execution through the database with escalation to SYSTEM, and arbitrary file read via bulk import. Each is surfaced as a first-class, validated attack step in the report.
- Shadow Credentials escalation: ADscan now detects when it can write a key credential to a target account and authenticate as it, and executes the full chain end to end.
- Extended-rights escalation is modeled per target and chained into attack paths: forced password reset, directory replication (DCSync), and LAPS password read.
- Control over a Group Policy Object is now chained through to code execution via a scheduled task on the machines the GPO applies to.
- Credential capture through a pivot: NTLM authentication can be captured across a routed tunnel, with per-target selection of the callback address.
- Writable-share credential bait (opt-in): ADscan plants a bait file on shares the current user can write to and captures the resulting authentication attempts as a background job that does not block the scan.
- Certificate Services attacks now run through a native implementation, including detection of delegated CA-management rights and detection of Extended Protection on the web-enrollment endpoint (which suppresses false ESC8 findings when enrollment is hardened).
- `adscan execute attack_paths` runs a single attack path or step against a saved workspace without a full scan. When the starting account is already owned, its credential is resolved from the workspace, so no username or password needs to be re-supplied. A companion re-arm resets step status so a path can be run again.
- REPL commands now accept flag-form arguments (`-d`/`--dc-ip`/`-u`/`-p`/`--host`/`--service`) alongside the existing positional form, with tab-completion for both flag names and values.
- Recovery of secrets protected with PowerShell `ConvertFrom-SecureString -Key`, chained into share-password findings.
- Web ports 8080 and 8443 are now included in the important-ports sweep and folded into service discovery.

### Changed

- Attack paths are ordered proof-first in the report and the web dashboard, leading with the validated low-privilege-to-domain-compromise path rather than theoretical ones.
- Attack-step headers in the report and web now read as plain-language business headlines, with the underlying technical name kept as a subtitle.
- More honest result states for attack paths: "Partially Validated" for a chain proven in part but not end to end, "Not Executed for Safety" for destructive steps ADscan deliberately refuses to run, and "Attack Surface Reduced — Hardening Observed" for avenues your own configuration closes.
- Remediation guidance is now written entirely in native Microsoft tooling (RSAT Active Directory module, `dsacls`, `Get-*`/`Set-*`), goes deeper on the exact object, command, and expected before/after, and no third-party or competitor product names appear anywhere in client-facing report text.
- The AD exposure score now combines proof strength with per-technique exploitability.
- The SQL Server post-authentication workflow runs automatically in unattended scans instead of defaulting to skip.
- New scan-configuration toggles for network pivoting and writable-share bait, available in both the CLI and the web console.
- Running the ADscan core directly on the host machine is now refused with a clear explanation; the tool runs only inside its container.

### Fixed

- An unauthenticated scan could fail to record its domain and silently drop findings.
- Password-spray coverage now distinguishes "lockout threshold unknown" from "lockout confirmed disabled" instead of conflating the two.
- A domain controller reachable but with its DNS service down is no longer reported as "Validation Failed".
- Scan timeline durations are no longer corrupted by mid-scan clock synchronization, which previously produced implausible multi-day phase times.
- Password cracking no longer takes over the terminal or prints recovered-hash previews into logs.
- Network preflight now correctly recognizes a hardened domain controller that exposes only Kerberos and LDAPS.
- Kerberos user enumeration streams its wordlist live with a dynamic early stop and no longer re-offers an auto-detect attempt that already failed.
- Directory changes ADscan makes (such as a planted key credential) are always disclosed in the report, and cleanup is reported accurately — including flagging the cases that require manual removal — even when a later step in the chain fails.
- Planted key credentials are removed by their exact stored value rather than a reformatted version, and the environment-change ledger is always initialized so every change ADscan made is attested.
- Group Policy password (GPP) findings are no longer misclassified, and false-positive findings are gated on confirmation before they reach the report.

### Removed

- Nine REPL commands were renamed to native names; the previous names are no longer accepted.
- The "Blocked by Active Controls" report category was removed. ADscan reports whether an attack path exists and never claims that a defensive product it cannot observe stopped an attack.

## [10.0.0] - 2026-07-17

### Added
- Password-strength auditing built into the scan. Credentials captured during a
  run (broadcast-poisoning responses, Kerberos service tickets, AS-REP hashes)
  are audited against a curated wordlist in the background while enumeration
  continues, and any recovered password is fed straight back into the attack
  path. Ships with the "ADscan AD Audit Wordlist", a 94-million-entry corpus, and
  a client-targeted wordlist generator that mines names, dates, and terms from the
  environment being assessed.
- Selectable cracking effort with realistic time estimates. A four-rung effort
  ladder (from a fast pass to a one-hour thorough run) is calibrated to the host's
  hardware so the estimated finish time is accurate before you commit, with live
  progress and ETA while it runs.
- Broadcast name-resolution poisoning capture. ADscan can passively capture
  network authentication attempts (LLMNR, NBT-NS, mDNS) as a background task to
  harvest credentials, surfaced as a finding and linked attack step. It runs with
  an explicit consent panel in interactive use and starts automatically in
  unattended scans, with an opt-out for out-of-scope or monitored engagements.
- Credential Harvest panel. A single view of every credential ADscan obtained
  during the scan (captured, cracked, and sprayed), each tagged with its privilege
  tier and what it can reach, plus an end-of-scan harvest summary and an on-demand
  `harvest` command.
- Privilege Blast Radius. Reports, the web platform, and the CLI now show the full
  set of assets and capabilities a single compromised account fans out to, making
  the reach of one weak credential explicit.
- Resumable scans. If a scan is interrupted (crash, disconnect, or a deliberate
  stop) ADscan offers to resume it from the last completed phase or host instead
  of starting over, and the web platform can stop a running scan gracefully and
  pick it back up.
- Background job management. A new `jobs` command lists long-running background
  work (poisoning capture, password cracking) and lets you review and stop it,
  with completed results surfaced at safe break points during the scan rather than
  interrupting the terminal.
- macOS and Apple Silicon support. The launcher now runs natively on macOS, and
  LITE and PRO images are published for ARM64/Apple Silicon in addition to x86-64.
- Scan configuration controls for cracking effort and poisoning, exposed both in
  the web platform and in the YAML scan-config file.
- Smoother first-run onboarding: a pre-filled workspace name, a first-run
  explainer, and an end-of-scan session rating prompt.

### Changed
- Credential recovery in reports and the web platform now classifies each
  harvested account by privilege tier and reach, so a cracked or captured password
  is shown in terms of what it actually unlocks.
- Network operations that previously relied on bundled external command-line tools
  (password spraying, share enumeration, SMB/LDAP hardening checks, local
  credential verification, account cleanup) now run on ADscan's built-in engine,
  giving consistent proxy support and a smaller footprint.

### Fixed
- Captured credentials are no longer lost in several edge cases: a sprayed
  credential deleted during re-verification, a captured hash dropped on a
  NetBIOS/domain-name mismatch, and a cracked password that could vanish if its
  background worker ended early.
- A best-effort file-copy step that retried against unreachable shares could stall
  and abort a long engagement; retries are now capped so the scan finishes.
- A corrupt or empty workspace file no longer breaks an existing workspace, and
  workspace writes are now atomic so an interrupted save cannot wipe collected
  data.
- Multi-domain resume now checkpoints correctly, so an interrupted scan across
  several domains can actually be resumed.
- Cross-forest and cross-realm Kerberos authentication now follows domain
  referrals correctly, including a crash on service tickets used for constrained
  delegation.
- The credential prompt now cancels cleanly on empty input, and unattended scans
  never block waiting for a prompt.
- Password-audit reporting is more accurate: an out-of-memory condition is
  reported as its own cause instead of "try a different wordlist", the patience/ETA
  notice is no longer far off, and long audit sessions are recorded reliably.
- Background cracking no longer competes with the interactive prompt for the
  terminal or for CPU, keeping the shell responsive while a crack runs.
- The Compliance page in the web platform now renders its interface text in
  English, and internal tool names no longer appear in client-facing live-scan
  output.

### Removed
- The bundled external third-party command-line security tools have been removed.
  Every capability they provided is now implemented directly in ADscan's native
  engine, which also reduces image size.

## [9.2.1] - 2026-06-29

### Added

- New `adscan doctor` preflight command: a non-interactive connection and environment check (reachability, enabled-user count, trust discovery) with JSON output. It also powers a live "Validate connection" console in the platform so you can confirm a target is ready before launching a scan.
- New `adscan execute <verb>` command to run a single step non-interactively without a full scan.
- Per-phase scan configuration: a dynamic "Create New Scan" form in the platform, and a `--scan-config` file for the CLI, to choose which phases, subphases and collectors run, scope the CVE check, and set lockout-safe spraying.
- Live scan visibility in the platform: watch hosts and users get discovered and compromised during a scan, with rate/ETA/elapsed progress for long steps (spraying, cracking, roasting, SMB/LDAP collection) at multi-thousand-host scale, and per-node provenance showing who was compromised, how, and the step that proves it.
- Share Exposure view: the SMB share tree with per-principal effective access, sensitive-file surfacing, and links to the related findings.
- Privilege Tier and Compromise Reach model across the CLI, report and platform: Tier 0/1/2 classification, a client glossary explaining it, tier breakdowns on the domain-takeover KPIs, and consistent reach labels.
- Cleanup and rollback reporting in the report and platform: every change ADscan made to the environment, split into reverted-and-verified versus manual-cleanup-required.
- Per-account credential provenance in the report and platform: how each credential was obtained, replacing generic "via unknown" attribution.
- Group Managed Service Accounts (gMSAs) are now tagged and kept in the Users inventory instead of being dropped alongside trust accounts.

### Changed

- Reach severity is now graded by the target's Privilege Tier and the access edge's control strength (full local admin outranks a remote session, which outranks database-only access), sharpening attack-path ordering.
- `adscan update` now reliably upgrades the launcher itself, and stale-runtime-image warnings are prominent and tell you to run it.
- The SMB enrichment sweep can be stopped early by the operator, from the CLI (Ctrl+C) or a button in the platform.

### Fixed

- Kerberos service-ticket and AS-REP hashes are now routed to the correct cracking mode per encryption type. On AES-only and hardened domains these hashes were previously sent to an RC4-only mode and silently never attempted.
- Credential verification now falls back to an NTLM bind when the Kerberos KDC is unreachable but LDAP/SMB is available, instead of failing with a misleading "verify the credential" message.
- Multi-host SMB sweeps now stop on account lockout instead of re-triggering the lockout across every remaining host.
- Share Exposure no longer reports a false Write or Full-Control right; rows whose NTFS permissions could not be verified are flagged as such.
- A DCSync capability already held by a domain-breaking principal is no longer reported as a separate finding.
- `adscan deliver --frameworks` now applies the selected compliance frameworks to the bonus documents (hardening playbook and remediation checklist), not just the main report.
- CLI numeric and selection prompts no longer hang or crash in non-interactive runs.

### Removed

- The WeasyPrint PDF path was removed; Chromium is now the sole report engine and the only `--report-engine` choice.

## [9.2.0] - 2026-06-23

### Added

- Live Scan Console in the Enterprise web platform: a real-time terminal view of a running scan in its own tab, with follow-tail, search, and a downloadable transcript that replays in full whether you open it mid-scan or after it finishes. A log-level toggle (Off / Verbose / Debug) filters the stream.
- Attack-graph edge detail in the web platform. Clicking any step now opens a two-level brief: plain-language business risk and impact for executives, and technique description, prerequisites, evidence, and command-level remediation for engineers, plus a "fixing this breaks N of M paths" blast-radius figure. It works even for theoretical steps that have no finding yet.
- Live finding detail during a running scan: a rich slide-over (description, impact, remediation, references, observed vs recommended) and a standalone finding register, both available before the scan completes.
- Exposure blast-radius dashboard: a headline showing what share of domain users have a validated path to full domain compromise, broken down into domain compromise, Tier 0 foothold, and stepping-stone.
- Engagement-posture Settings in the web platform: independent Offline-mode and Send-telemetry toggles, applied per scan.
- MSSQL authorization mapping: the scan enumerates SQL access and sysadmin rights across reachable database servers and adds them to the attack graph as escalation paths.
- Deleted-object (AD Recycle Bin) attack surface: ADscan discovers restorable tombstoned objects, flags ones an attacker could write to or reanimate, and can chain a restore into a live escalation path.
- Offline credential extraction from virtual-machine artifacts left on shares: virtual disks, including snapshot and differencing chains, and memory images are parsed offline to recover credentials.
- Machine-password rotation auditing: ADscan recovers the real rotation interval from policy and reports computers whose machine passwords are not rotating, scored by how stale they are.
- New findings for duplicate computer DNS (several enabled computer names pointing at one IP) and stale or obsolete enabled computers.
- Structured remediation runbooks on every finding: each carries a primary fix plus a fallback for constrained environments, with concrete GPO / PowerShell / registry / certutil commands and a validation step.
- Affected-assets appendix: deliverables now bundle a complete CSV and JSON list of every affected host, account, or certificate template, with inline lists capped for readability in large environments.
- Credential provenance: every recovered credential is labelled with how it was obtained, shown across the report and the web platform. The scan's own starting credential is no longer counted as a compromised credential.
- NIS2 is now a distinct, selectable compliance framework, previously folded into ENS.

### Changed

- Deliverables restructured into three documents: a concise Security Assessment Report (where, and how bad), an AD Hardening Playbook (deep remediation runbooks and a 30-day plan), and an AD Control Coverage Report (what was tested and what you are verified clear on). The MITRE coverage view is folded into the main report.
- Affected-assets lists now name the true affected entities: the vulnerable certificate template and issuing CA for ADCS findings, and the real hosts or accounts for posture findings, instead of the attack path's end target or a blanket "domain-wide".
- Multi-domain trust scope now defaults to the origin domain only; enumerating trusted domains is opt-in, since clients often do not authorize it. In the web platform the operator opts additional domains in through a domain-topology graph.
- Compliance frameworks are now opt-in, and the report and web view honor exactly the frameworks you selected for the scan (previously a fixed default set was shown regardless).
- After reaching Domain Admin, an audit now replicates the full credential database once, matching the CTF flow, so lateral-movement and offline-cracking impact is demonstrated rather than left implied.
- Spraying is redesigned into a coverage-driven, lockout-aware flow: it excludes already-locked and already-owned accounts, computes an effective bad-password count against the real lockout window, and covers username-as-password, blank-password, and pre-2000 computer variants.
- The web platform now presents a single workspace dashboard and lands you straight on your workspace when there is only one.
- Attack paths in domain scope return the shortest high-value route by default.
- The important-port scan streams results live into the scan dashboard with a top-open-ports ranking.

### Fixed

- Share looting and bait-drop now run as the assessed user rather than the session's active credential, so credentials embedded on shares that only that user can reach are no longer missed.
- Writable-share detection no longer reports false write access on read-only shares; effective access is intersected with the share-level cap and confirmed before an edge is drawn.
- A permission change is only offered when the granted right actually allows it (force-change-password no longer surfaced on rights that cannot perform it).
- Guest and null SMB sessions use NTLM instead of Kerberos, fixing a regression that broke them against hardened hosts.
- Kerberos service tickets are resolved against each host's own name during authenticated share enumeration, and a stale DNS name is self-healed at the connection layer, fixing authentication failures against non-DC hosts.
- Clock synchronization for certificate-based Kerberos (PKINIT and shadow credentials) now steps the host clock to the domain controller when needed and self-heals on drift.
- Remediation now renders for ADCS ESC techniques that previously showed no fix, and remediation accuracy was corrected for LSA Secrets and ADCS ESC9 / ESC10 / ESC16.
- The report cover no longer shows an internal execution-workspace name in place of the client name.
- Several client-facing strings that had leaked Spanish in the web platform and the DORA report section are now in English.
- The web deliverable-kit request no longer hits a dead route, restoring the compliance-framework export.
- In non-interactive and CI runs, live progress panels no longer flood the log.

### Removed

- The standalone MITRE Remediation Checklist and Coverage Matrix deliverables; their content is folded into the new three-document set.
- The web platform no longer offers unauthenticated scans or the CTF engagement type; both remain available from the command line.

## [9.1.1] - 2026-06-09

### Added

- AD Exposure Score: a single 0-100% headline metric for how exposed a domain is to full compromise from a low-privilege foothold, with a separate "Proven" figure (validated, not estimated). It leads the executive summary, the executive PDF hero on page 2, the technical report JSON, and the web dashboard, where it also trends over time across scans.
- Sample teaser report: a new short (~6-page) report profile for cold outreach, with a cover, industry benchmark, executive summary, one headline attack path, a DORA snapshot, and a call to action.
- The SMB share phase now captures credentials from writable shares (planting a lure that harvests authentication material) alongside the existing readable-share credential hunt.

### Changed

- PRO runs are now as fast as LITE. A packaging choice had made PRO 12-20x slower on large graphs; attack-path computation that previously took hundreds of seconds now finishes in tens.
- Attack paths that reach full domain compromise are now ranked above paths that only gain a foothold on a domain controller, so the top-listed path (and the one an unattended run executes) is the most impactful one.
- More domain-compromise routes are surfaced and correctly labeled: taking over a privileged user's logged-on session to run code as them or recover their credentials, constrained-delegation abuse, and admin access on a writable domain controller now chain through to "Domain Compromised".
- After the domain is compromised through an attack path, an audit run now re-collects the environment as the compromised admin and runs the credential-harvesting sweep automatically; previously this happened only when your starting account was already a Domain Admin. Redundant attack-path prompts after compromise were removed.
- Unattended (CI) audit runs are bounded on large estates: the readable-share credential hunt scans the top 25 highest-risk shares (logged; re-run interactively for all), and the heavy-artifact deep-analysis phase is skipped by default.
- The SMB share phase was renamed from "Share Credential Hunt" to "SMB Share Exposure".
- Before planting a share lure, ADscan asks for confirmation first and performs no folder enumeration if you decline (audit defaults to no, CTF defaults to yes).

### Fixed

- On rootless Docker and Podman, ADscan no longer fails at startup with a cryptic "Operation not permitted". It starts in a reduced-network mode and shows a clear panel covering what works, what is degraded, and how to restore full features.
- Very large SMB collections that could hang for many hours are fixed (a resource leak triggered by unreachable or dropped hosts).
- Credential replication against a bare account name such as `administrator` or `krbtgt` in a multi-domain forest now targets the correct domain instead of returning no data.
- Share access reporting no longer over-reports read-only shares as writable. Shares like NETLOGON and SYSVOL now show the effective access your account actually has, not the raw share grant.

### Removed

- The separate ADCS discovery step was removed from the scan flow; certificate-services detection is now handled earlier in the graph collection, so the scan runs one fewer redundant step.

## [9.1.0] - 2026-06-04

### Added

- SPN-jacking attack path. ADscan now detects and executes SPN-jacking with constrained delegation: it relocates a service principal name onto a target computer and impersonates a privileged user against it, turning a write-over-a-machine-account right into a full compromise path. Modeled in the attack graph and shown in reports.
- NTLMv1 exposure across the estate. A per-host sweep classifies which machines still negotiate NTLMv1 (not only the domain controller), with a live classification dashboard and a review table that flags NTLMv1 hosts as the actionable targets. The resulting coerce-to-relay and offline-crack techniques are modeled as attack steps with business labels and compliance mappings for ENS, NIS2, DORA, ISO 27001, and PCI DSS.
- NTLM-relay-to-LDAP workflow. A new relay command coerces a target, relays the authentication to LDAP, and writes either resource-based delegation or Shadow Credentials, then mints a service ticket to continue the chain. It opens with a go/no-go feasibility panel, resolves the victim's name automatically, can reuse an existing controlled machine account instead of creating a new one, and tracks every change it makes for clean rollback.
- Credential capture via writable-share bait. ADscan can drop a passive bait file into a writable share so that a user who merely browses the folder authenticates to ADscan, capturing their NTLM response. Supports per-folder targeting across multiple shares under one listener, reports the actual captured version (NTLMv1 flagged as higher value), and offers to crack the captured hash offline.
- MSSQL escalation to Domain Admin through service-account impersonation. When a SQL service account owns its own service principal name, ADscan can impersonate a privileged account to reach database sysadmin. On a domain controller, takeover now offers either creating a new Domain Admin account or promoting an already-controlled user.
- Effective share access. SMB share enumeration reports effective access (share permissions intersected with the underlying NTFS permissions) instead of share-level permissions alone, removing false "writable" results on hardened file servers.
- Progress feedback for long operations. SMB collection, Kerberos user enumeration, password spraying, and the important-port scan now show a live progress dashboard, with an up-front notice when a run is expected to take a while.
- Collection scope selector. At the start of domain collection you can choose which sub-collections run (directory/ACL base, local accounts, shares) for a faster directory-only pass.

### Changed

- Attack paths are ordered by how directly they reach domain compromise, and a foothold on a Tier 0 asset where control is still pending appears in its own "Tier 0 Footholds" section rather than being counted as a full domain compromise.
- Domain controller and KDC address selection is now reachability-aware, so ADscan uses the address it can actually reach on multi-homed hosts and over VPN instead of an internal, unroutable one.
- Large-estate SMB collection skips hosts that do not answer on the SMB port and skips disabled computer accounts, cutting scan time substantially (per-host timeouts on dead hosts were the main bottleneck).
- Durable AD objects ADscan creates during an engagement (machine accounts, delegation grants) are kept on success and reverted on failure, and the exit "revert these changes?" prompt now defaults to reverting so pressing Enter leaves a clean environment.
- Accounts ADscan mints (during MSSQL and relay workflows) now get a policy-compliant password by default, an editable name and password, and are rolled back automatically after use.

### Fixed

- Reliable operation against hardened domain controllers. NTLM-disabled / Kerberos-only DCs, AES-only KDCs with a non-default Kerberos salt, DCs enforcing LDAP signing and channel binding, and restricted-anonymous DCs are now detected and handled correctly. This resolves cases where the attack-graph collector returned no results, authentication or certificate enrollment failed, or a hardening control was mis-reported.
- Credential coercion now works against member servers and patched/hardened hosts that previously returned access-denied.
- Trust enumeration no longer misroutes to the wrong domain controller for a trusted domain, which had caused failed cross-domain lookups.
- Password reset via the ForceChangePassword right works again; a regression had corrupted the new password value and produced a misleading "insufficient rights" message.
- Cracking of Kerberos service-ticket and AS-REP hashes no longer silently fails to load the hashes.
- Attack paths no longer show false positives in which reaching a host through a user-level session was treated as owning that host.
- ADCS web enrollment (ESC8) is no longer falsely reported on hosts running unrelated web services with no certificate endpoint.
- Flag collection survives domain controllers that aggressively reset SMB sessions and now finds flags in custom top-level and domain-suffixed profile directories.
- Blank-password default accounts (such as Guest) are no longer stored or reused as credentials.
- The listener used for credential capture no longer crashes on connections from modern Windows SMB clients.
- The LITE post-scan panel no longer lists commands that do not exist.

### Removed

- (none)

## [9.0.1] - 2026-05-31

### Added
- Automatic credential recovery when a discovered account is not found in the
  domain: the recovered secret is fuzzy-matched against enumerated users and
  verified live, with a lockout-safe password-spray fallback to identify the
  account the secret actually belongs to.

### Changed

### Fixed
- WinRM Kerberos authentication now reuses the workspace TGT ticket cache (or
  mints one from the recovered password), fixing "matching credential not
  found" failures in environments without a local Kerberos credential cache.
- MSSQL Kerberos logins now target the domain KDC explicitly, fixing
  authentication when the runtime cannot resolve the KDC via DNS.

### Removed

## [9.0.0] - 2026-05-20

### Added
- S4U2Self elevation for machine account credentials with notifier callbacks
- LSA secrets parsing: Kerberos password, security questions, DefaultPassword
- AES-256 key derivation for machine account SMB/Kerberos authentication
- Backup Operators escalation path via RRP with S4U2Self elevation
- Machine account credential persistence and DC short hostname resolution
- Winlogon DefaultUserName retrieval in LSA secret parsing
- Clock-skew patches applied before all Kerberos calls

### Fixed
- AP-REQ uses clock-skew-adjusted time in construct_apreq_from_ticket
- Stale history entries suppressed in LSA secrets parsing
- Trailing null bytes stripped from Winlogon DefaultUserName

## [8.0.0] - 2026-04-26

### Added
- Major release — see GitHub release notes for full details

## [7.2.0] - 2026-04-19

### Added
- See GitHub release notes for details

## [7.1.0] - 2026-04-15

### Added
- See GitHub release notes for details

## [7.0.0] - 2026-04-13

### Added
- See GitHub release notes for details

## [6.5.0] - 2026-04-09

### Added
- See GitHub release notes for details

[Unreleased]: https://github.com/ADScanPro/adscan/compare/v15.1.0...HEAD
[15.1.0]: https://github.com/ADScanPro/adscan/compare/v15.0.0...v15.1.0
[15.0.0]: https://github.com/ADScanPro/adscan/compare/v14.0.0...v15.0.0
[14.0.0]: https://github.com/ADScanPro/adscan/compare/v13.2.0...v14.0.0
[13.2.0]: https://github.com/ADScanPro/adscan/compare/v13.1.0...v13.2.0
[13.1.0]: https://github.com/ADScanPro/adscan/compare/v13.0.0...v13.1.0
[13.0.0]: https://github.com/ADScanPro/adscan/compare/v12.0.0...v13.0.0
[12.0.0]: https://github.com/ADScanPro/adscan/compare/v11.3.0...v12.0.0
[11.3.0]: https://github.com/ADScanPro/adscan/compare/v11.2.0...v11.3.0
[11.2.0]: https://github.com/ADScanPro/adscan/compare/v11.1.0...v11.2.0
[11.1.0]: https://github.com/ADScanPro/adscan/compare/v11.0.0...v11.1.0
[11.0.0]: https://github.com/ADScanPro/adscan/compare/v10.1.0...v11.0.0
[10.1.0]: https://github.com/ADScanPro/adscan/compare/v10.0.0...v10.1.0
[10.0.0]: https://github.com/ADScanPro/adscan/compare/v9.2.1...v10.0.0
[9.2.1]: https://github.com/ADScanPro/adscan/compare/v9.2.0...v9.2.1
[9.2.0]: https://github.com/ADScanPro/adscan/compare/v9.1.1...v9.2.0
[9.1.1]: https://github.com/ADScanPro/adscan/compare/v9.1.0...v9.1.1
[9.1.0]: https://github.com/ADScanPro/adscan/compare/v9.0.1...v9.1.0
[9.0.1]: https://github.com/ADScanPro/adscan/compare/v9.0.0...v9.0.1
[9.0.0]: https://github.com/ADScanPro/adscan/compare/v8.0.0...v9.0.0
[8.0.0]: https://github.com/ADScanPro/adscan/compare/v7.2.0...v8.0.0
[7.2.0]: https://github.com/ADScanPro/adscan/compare/v7.1.0...v7.2.0
[7.1.0]: https://github.com/ADScanPro/adscan/compare/v7.0.0...v7.1.0
[7.0.0]: https://github.com/ADScanPro/adscan/compare/v6.5.0...v7.0.0
[6.5.0]: https://github.com/ADScanPro/adscan/releases/tag/v6.5.0
