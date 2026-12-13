"""The founder-reviewed golden cases (spec section 3.6), as vectors.

One list read by the unit test, the audit tool, the severity annex and the
public calculator export, so the expectation is written once.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class GoldenCase:
    """One expected grade."""

    case: str
    label: str
    vector: str
    band: str
    score: float


GOLDEN_CASES: tuple[GoldenCase, ...] = (
    GoldenCase(
        "G1",
        "DCSync, Authenticated Users, not executed",
        "ads2.dcsync.t2t0d.na.all.theo",
        "critical",
        98.6,
    ),
    GoldenCase(
        "G2",
        "DCSync, one Tier 2 user, not executed",
        "ads2.dcsync.t2t0d.na.one.theo",
        "critical",
        92.7,
    ),
    GoldenCase(
        "G3",
        "DCSync, one Tier 2 user, executed",
        "ads2.dcsync.t2t0d.na.one.proven",
        "critical",
        92.9,
    ),
    GoldenCase(
        "G4",
        "AdminTo a DC, Authenticated Users",
        "ads2.adminto.t2t0d.full.all.theo",
        "critical",
        98.0,
    ),
    GoldenCase(
        "G5",
        "AdminTo a DC, one user",
        "ads2.adminto.t2t0d.full.one.theo",
        "critical",
        92.3,
    ),
    GoldenCase(
        "G6",
        "CanRDP to a DC, Authenticated Users",
        "ads2.canrdp.t2t0d.sess.all.theo",
        "critical",
        92.6,
    ),
    GoldenCase(
        "G7",
        "CanRDP to a DC, one user",
        "ads2.canrdp.t2t0d.sess.one.theo",
        "high",
        70.0,
    ),
    GoldenCase(
        "G8",
        "CanRDP to a Tier 1 server, one user",
        "ads2.canrdp.t2t1.sess.one.theo",
        "low",
        35.9,
    ),
    GoldenCase(
        "G9",
        "CanRDP to a Tier 1 server, Authenticated Users",
        "ads2.canrdp.t2t1.sess.all.theo",
        "medium",
        50.2,
    ),
    GoldenCase(
        "G10",
        "Kerberoasting, Tier 0 direct, cracked",
        "ads2.kerberoasting.t2t0d.na.all.proven.k-c",
        "critical",
        98.9,
    ),
    GoldenCase(
        "G11",
        "Kerberoasting, Tier 0 direct, wordlist failed",
        "ads2.kerberoasting.t2t0d.na.all.att.k-w",
        "high",
        74.9,
    ),
    GoldenCase(
        "G12",
        "Kerberoasting, Tier 0 direct, not executed",
        "ads2.kerberoasting.t2t0d.na.all.theo",
        "high",
        75.7,
    ),
    GoldenCase(
        "G13",
        "Kerberoasting, Tier 0 escalation-capable, cracked",
        "ads2.kerberoasting.t2t0e.na.all.proven.k-c",
        "critical",
        96.4,
    ),
    GoldenCase(
        "G14",
        "Kerberoasting, Tier 0 escalation-capable, wordlist failed",
        "ads2.kerberoasting.t2t0e.na.all.att.k-w",
        "high",
        71.6,
    ),
    GoldenCase(
        "G15",
        "Kerberoasting, Tier 0 escalation-capable, not executed",
        "ads2.kerberoasting.t2t0e.na.all.theo",
        "high",
        72.2,
    ),
    GoldenCase(
        "G16",
        "Kerberoasting, Tier 1, cracked",
        "ads2.kerberoasting.t2t1.na.all.proven.k-c",
        "high",
        71.3,
    ),
    GoldenCase(
        "G17",
        "Kerberoasting, Tier 1, wordlist failed",
        "ads2.kerberoasting.t2t1.na.all.att.k-w",
        "medium",
        50.0,
    ),
    GoldenCase(
        "G18",
        "Kerberoasting, Tier 1, not executed",
        "ads2.kerberoasting.t2t1.na.all.theo",
        "medium",
        51.3,
    ),
    GoldenCase(
        "G19",
        "Kerberoasting, Tier 2 (same tier), cracked",
        "ads2.kerberoasting.lat.na.all.proven.k-c",
        "medium",
        52.3,
    ),
    GoldenCase(
        "G20",
        "Kerberoasting, Tier 2, wordlist failed",
        "ads2.kerberoasting.lat.na.all.att.k-w",
        "low",
        36.7,
    ),
    GoldenCase(
        "G21",
        "Kerberoasting, Tier 2, not executed",
        "ads2.kerberoasting.lat.na.all.theo",
        "low",
        37.6,
    ),
    GoldenCase(
        "G22",
        "Kerberoasting, Tier 0 direct, not executed, AES only",
        "ads2.kerberoasting.t2t0d.na.all.theo.k-a",
        "high",
        74.2,
    ),
    GoldenCase(
        "G23",
        "AS-REP roasting from anyone, Tier 0 direct, not executed",
        "ads2.asreproasting.t2t0d.na.unauth.theo",
        "high",
        78.0,
    ),
    GoldenCase(
        "G24",
        "AS-REP roasting from anyone, Tier 0 direct, cracked",
        "ads2.asreproasting.t2t0d.na.unauth.proven.k-c",
        "critical",
        100.0,
    ),
    GoldenCase(
        "G25",
        "AS-REP roasting from anyone, Tier 2, cracked",
        "ads2.asreproasting.lat.na.unauth.proven.k-c",
        "medium",
        55.0,
    ),
    GoldenCase(
        "G26",
        "GenericAll, Authenticated Users, on a DC computer",
        "ads2.genericall.t2t0d.na.all.theo",
        "critical",
        98.6,
    ),
    GoldenCase(
        "G27",
        "Tier 0 password in a share Domain Users can read",
        "ads2.passwordinshare.t2t0d.na.all.theo",
        "critical",
        98.0,
    ),
    GoldenCase(
        "G28",
        "Tier 0 password in a share a 3-member group can read",
        "ads2.passwordinshare.t2t0d.na.few.theo",
        "critical",
        93.8,
    ),
    GoldenCase(
        "G30",
        "GenericAll, one user, on Backup Operators",
        "ads2.genericall.t2t0e.na.one.theo",
        "high",
        71.7,
    ),
    GoldenCase(
        "G31",
        "GenericAll, one user, on Backup Operators, executed (execution no longer promotes the band)",
        "ads2.genericall.t2t0e.na.one.proven",
        "high",
        72.0,
    ),
    GoldenCase(
        "G32",
        "GenericAll, 60% of accounts, on Backup Operators",
        "ads2.genericall.t2t0e.na.most.theo",
        "critical",
        95.2,
    ),
    GoldenCase(
        "G33",
        "CanRDP to an AD CS CA host, one user",
        "ads2.canrdp.t2t0e.sess.one.theo",
        "high",
        70.0,
    ),
    GoldenCase(
        "G34",
        "GenericAll, one user, on a Tier 1 server",
        "ads2.genericall.t2t1.na.one.theo",
        "medium",
        50.4,
    ),
    # Review batch, 2026-12-07.
    GoldenCase(
        "G37",
        "Kerberoasting a managed (gMSA) Tier 0 account, not cracked (no High floor)",
        "ads2.kerberoasting.t2t0d.na.all.theo.k-m",
        "medium",
        58.9,
    ),
    GoldenCase(
        "G38",
        "SQLAccess to a DC, every account, executed (no host exec without a further step)",
        "ads2.sqlaccess.t2t0d.low.all.proven",
        "high",
        70.0,
    ),
    # Founder decision, 2026-12-08: a guest or null session is unauthenticated
    # information disclosure, with no tier jump (the target is reached, nothing is
    # controlled), graded by what it discloses and never by the route it enables.
    # Fourth review, 2026-12-09: the shares of a domain controller (SYSVOL,
    # NETLOGON) are Medium; the shares of a member server stay Low (G48).
    GoldenCase(
        "G39",
        "Guest SMB session on a DC, its shares readable (disclosure)",
        "ads2.guestsharereaddc.disc.na.unauth.proven",
        "medium",
        45.0,
    ),
    GoldenCase(
        "G41",
        "AdminTo a Tier 1 server from every account (broad-reach Tier 1 floor)",
        "ads2.adminto.t2t1.full.all.theo",
        "high",
        70.0,
    ),
    GoldenCase(
        "G42",
        "DCSync from a disabled sync account no enabled account can use (latent, still Critical)",
        "ads2.dcsync.t2t0d.na.none.theo",
        "critical",
        90.3,
    ),
    # Second review, 2026-12-08: SQL sysadmin graded as control (S1). G40 (MS17-010)
    # left the model: a CVE the scanner observes is graded by its finding's rule (B3).
    GoldenCase(
        "G43",
        "SQL sysadmin on a Tier 1 server, one user (above a remote session, below local admin)",
        "ads2.sqladmin.t2t1.cond.one.theo",
        "medium",
        40.7,
    ),
    GoldenCase(
        "G44",
        "SQL sysadmin on a Tier 1 server, every account (broad-reach Tier 1 floor)",
        "ads2.sqladmin.t2t1.cond.all.theo",
        "high",
        70.0,
    ),
    GoldenCase(
        "G45",
        "SQL sysadmin on a DC's instance, one user (SYSTEM on the DC)",
        "ads2.sqladmin.t2t0d.cond.one.theo",
        "critical",
        90.0,
    ),
    # Disclosure, founder decision 2026-12-08 (see G39).
    GoldenCase(
        "G46",
        "SMB null session on a DC, accounts and descriptions read over MS-SAMR (disclosure)",
        "ads2.nullsessionsamr.disc.na.unauth.proven",
        "medium",
        55.0,
    ),
    GoldenCase(
        "G47",
        "Guest SMB session on a DC, account list read by RID cycling (disclosure)",
        "ads2.guestridcycling.disc.na.unauth.proven",
        "medium",
        50.0,
    ),
    # Fourth review, 2026-12-09: the disclosure cap made total.
    GoldenCase(
        "G48",
        "Guest SMB session on a member server, its shares readable (disclosure)",
        "ads2.guestshareread.disc.na.unauth.proven",
        "low",
        30.0,
    ),
    GoldenCase(
        "G49",
        "Anonymous LDAP bind on a DC, the directory read (disclosure)",
        "ads2.ldapanonymousread.disc.na.unauth.proven",
        "medium",
        55.0,
    ),
    GoldenCase(
        "G50",
        "SMB null session accepted on a DC, no account disclosed (disclosure)",
        "ads2.nullsessionempty.disc.na.unauth.proven",
        "low",
        20.0,
    ),
    # G51 and G52 (an uncracked timeroast on a DC) were withdrawn on 2026-12-09:
    # a timeroast step is reported only when its hash was cracked (success-only
    # by design), so the case never reaches a client. The defensive rule that
    # grades it Low stays in the model and is tested on its own
    # (tests/unit/core/severity_model/test_timeroast_defensive_rule.py).
)
