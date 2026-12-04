"""
finding_generator.py
====================
Generates synthetic security findings so the pipeline can be exercised without
a domain-joined Windows machine.

Why this exists
---------------
The scanners fall back to a fixed list of eight mock findings when pywin32 or a
domain controller is unavailable. That is enough to prove the pipeline runs, but
everyone who clones this repository then sees the identical audit forever - the
same eight findings, the same controls, the same report. You cannot tell whether
the mapping is doing real work or whether the project has simply memorised one
example.

This module produces a different, plausible organization each time. Findings
follow the same Finding schema the real scanners emit, so Phases 3 to 6 cannot
tell the difference.

Safety
------
Every address is from a range IANA reserves for documentation (RFC 5737):
192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24. These are not routable and can
never belong to a real organization, so generated findings can be committed,
pasted into an issue, or sent to a model without leaking anything. Account and
host names are drawn from fictional lists for the same reason.

Usage
-----
  python phase2/finding_generator.py --profile small-office --out data/findings.json
  python phase2/finding_generator.py --profile breached --count 25 --seed 7
  python phase2/finding_generator.py --list-profiles
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phase2.finding_schema import Finding, FindingSource, Severity


# ---------------------------------------------------------------------------
# Fictional building blocks
# ---------------------------------------------------------------------------
# RFC 5737 documentation ranges only. Never a real address.

DOC_NETS = ("192.0.2.", "198.51.100.", "203.0.113.")

STAFF = (
    "a.okafor", "b.lindqvist", "c.marchetti", "d.whitfield", "e.nakamura",
    "f.abiodun", "g.petrov", "h.castellanos", "i.oyelaran", "j.brennan",
    "k.svensson", "l.dubois", "m.ferreira", "n.haddad", "o.kowalski",
)

SERVICE_ACCOUNTS = (
    "svc_backup", "svc_sql", "svc_scanner", "svc_print", "svc_sync",
    "svc_monitor", "svc_mailrelay",
)

ADMIN_ACCOUNTS = ("administrator", "admin", "it_admin", "helpdesk_admin")

HOSTS = (
    "RECEPTION-01", "FRONTDESK-02", "CASEWORK-03", "CASEWORK-04", "FINANCE-01",
    "DIRECTOR-LT", "CLINIC-KIOSK", "VOLUNTEER-01", "SERVER-FILES", "SERVER-DC1",
)

PRIVILEGED_GROUPS = (
    "Domain Admins", "Enterprise Admins", "Backup Operators",
    "Account Operators", "Server Operators",
)


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------
# Each profile is a different kind of organization, because an audit tool that
# only ever sees one shape of input has not really been tested. `weights` sets
# how often each finding type appears; `severity_shift` nudges the whole set up
# or down.

PROFILES: dict[str, dict] = {
    "small-office": {
        "blurb": "A ten-person nonprofit office. Ordinary neglect, no attack.",
        "count": 8,
        "weights": {
            "failed_logon": 3, "brute_force": 1, "privilege": 2, "lockout": 1,
            "stale_accounts": 2, "password_policy": 2, "privileged_group": 2,
            "audit_policy": 1, "shared_account": 1,
        },
        "severity_shift": 0,
    },
    "clinic": {
        "blurb": "A community health clinic: shared kiosks, high staff turnover.",
        "count": 12,
        "weights": {
            "failed_logon": 3, "brute_force": 1, "privilege": 2, "lockout": 2,
            "stale_accounts": 4, "password_policy": 2, "privileged_group": 2,
            "audit_policy": 1, "shared_account": 3,
        },
        "severity_shift": 0,
    },
    "legal-aid": {
        "blurb": "A legal aid office holding case files. Tight on staff, tight on budget.",
        "count": 10,
        "weights": {
            "failed_logon": 2, "brute_force": 1, "privilege": 3, "lockout": 1,
            "stale_accounts": 3, "password_policy": 3, "privileged_group": 3,
            "audit_policy": 2, "shared_account": 2,
        },
        "severity_shift": 0,
    },
    "breached": {
        "blurb": "An organization with an attack in progress. Noisy and urgent.",
        "count": 20,
        "weights": {
            "failed_logon": 6, "brute_force": 5, "privilege": 4, "lockout": 4,
            "stale_accounts": 2, "password_policy": 1, "privileged_group": 2,
            "audit_policy": 3, "shared_account": 1,
        },
        "severity_shift": 1,
    },
    "well-run": {
        "blurb": "A well-managed office. Few findings, mostly minor - the quiet case.",
        "count": 4,
        "weights": {
            "failed_logon": 3, "brute_force": 0, "privilege": 1, "lockout": 1,
            "stale_accounts": 1, "password_policy": 1, "privileged_group": 0,
            "audit_policy": 0, "shared_account": 0,
        },
        "severity_shift": -1,
    },
}

DEFAULT_PROFILE = "small-office"

_SEVERITY_LADDER = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _shift(severity: Severity, steps: int) -> Severity:
    """Move a severity up or down the ladder, clamped at both ends."""
    if steps == 0:
        return severity
    i = _SEVERITY_LADDER.index(severity)
    return _SEVERITY_LADDER[max(0, min(len(_SEVERITY_LADDER) - 1, i + steps))]


class FindingGenerator:
    """
    Builds a set of synthetic findings for one fictional organization.

    Seeded: the same seed always produces the same organization, which is what
    makes a generated set usable in a test or a bug report.
    """

    def __init__(self, profile: str = DEFAULT_PROFILE, seed: int | None = None,
                 count: int | None = None):
        if profile not in PROFILES:
            raise ValueError(
                f"Unknown profile '{profile}'. Choose one of: "
                f"{', '.join(sorted(PROFILES))}"
            )
        self.profile_name = profile
        self.profile = PROFILES[profile]
        self.count = count if count is not None else self.profile["count"]
        self.rng = random.Random(seed)
        self._counters: dict[str, int] = {}

    # ------------------------------------------------------------------

    def _next_id(self, prefix: str) -> str:
        self._counters[prefix] = self._counters.get(prefix, 0) + 1
        return f"{prefix}-{self._counters[prefix]:03d}"

    def _ip(self) -> str:
        return self.rng.choice(DOC_NETS) + str(self.rng.randint(2, 254))

    def _when(self) -> datetime:
        return datetime.now(timezone.utc) - timedelta(
            hours=self.rng.randint(0, 23), minutes=self.rng.randint(0, 59)
        )

    def _make(self, severity: Severity, **kwargs) -> Finding:
        return Finding(
            timestamp=self._when(),
            severity=_shift(severity, self.profile["severity_shift"]),
            **kwargs,
        )

    # ------------------------------------------------------------------
    # One builder per kind of finding. Each mirrors something a real scanner
    # emits, with the wording the detectors actually produce.
    # ------------------------------------------------------------------

    def _failed_logon(self) -> Finding:
        account = self.rng.choice(STAFF + SERVICE_ACCOUNTS)
        ip = self._ip()
        return self._make(
            Severity.HIGH,
            finding_id=self._next_id("EVT-4625"),
            source=FindingSource.WINDOWS_EVENT_LOG,
            event_id=4625,
            description=f"Failed logon attempt by account '{account}' from {ip}",
            raw_data={"field_5": account, "field_19": ip},
        )

    def _brute_force(self) -> Finding:
        account = self.rng.choice(SERVICE_ACCOUNTS + ADMIN_ACCOUNTS)
        attempts = self.rng.randint(15, 240)
        return self._make(
            Severity.CRITICAL,
            finding_id=self._next_id("BF"),
            source=FindingSource.WINDOWS_EVENT_LOG,
            description=(
                f"Possible brute-force attack: account '{account}' had {attempts} "
                "failed logons in the last 24 hours"
            ),
            raw_data={"account": account, "failure_count": attempts},
        )

    def _privilege(self) -> Finding:
        account = self.rng.choice(STAFF)
        return self._make(
            Severity.MEDIUM,
            finding_id=self._next_id("EVT-4672"),
            source=FindingSource.WINDOWS_EVENT_LOG,
            event_id=4672,
            description=f"Special privileges assigned to '{account}' (privilege escalation)",
            raw_data={"field_5": account},
        )

    def _lockout(self) -> Finding:
        account = self.rng.choice(ADMIN_ACCOUNTS + STAFF)
        host = self.rng.choice(HOSTS)
        return self._make(
            Severity.HIGH,
            finding_id=self._next_id("EVT-4740"),
            source=FindingSource.WINDOWS_EVENT_LOG,
            event_id=4740,
            description=f"Account '{account}' locked out from {host}",
            raw_data={"field_5": account, "field_13": host},
        )

    def _audit_policy(self) -> Finding:
        account = self.rng.choice(ADMIN_ACCOUNTS)
        return self._make(
            Severity.HIGH,
            finding_id=self._next_id("EVT-4719"),
            source=FindingSource.WINDOWS_EVENT_LOG,
            event_id=4719,
            description=(
                f"System audit policy was changed by '{account}' - logging may have "
                "been reduced or disabled"
            ),
            raw_data={"field_5": account},
        )

    def _stale_accounts(self) -> Finding:
        n = self.rng.randint(3, 40)
        return self._make(
            Severity.MEDIUM,
            finding_id=self._next_id("ADS"),
            source=FindingSource.ACTIVE_DIRECTORY,
            description=(
                f"{n} enabled user accounts have not logged in for more than 90 days"
            ),
            raw_data={"stale_account_count": n, "threshold_days": 90},
        )

    def _privileged_group(self) -> Finding:
        group = self.rng.choice(PRIVILEGED_GROUPS)
        members = self.rng.randint(5, 22)
        return self._make(
            Severity.MEDIUM,
            finding_id=self._next_id("ADG"),
            source=FindingSource.ACTIVE_DIRECTORY,
            description=(
                f"Privileged group '{group}' has {members} members - principle of "
                "least privilege suggests far fewer"
            ),
            raw_data={"group": group, "member_count": members},
        )

    def _shared_account(self) -> Finding:
        account = self.rng.choice(("frontdesk", "reception", "volunteer", "clinic_kiosk"))
        hosts = self.rng.sample(HOSTS, self.rng.randint(2, 5))
        return self._make(
            Severity.HIGH,
            finding_id=self._next_id("ADX"),
            source=FindingSource.ACTIVE_DIRECTORY,
            description=(
                f"Account '{account}' signed in from {len(hosts)} different machines - "
                "shared logins make it impossible to tell who did what"
            ),
            raw_data={"account": account, "hosts": hosts},
        )

    def _password_policy(self) -> Finding:
        kind = self.rng.choice(("length", "lockout", "expiry", "complexity"))
        if kind == "length":
            length = self.rng.choice((6, 7, 8, 10))
            text = (f"Password minimum length is {length} characters - NIST SP 800-63B "
                    "recommends at least 12")
            raw = {"min_password_length": length}
        elif kind == "lockout":
            text = ("Account lockout policy is disabled - accounts have no brute-force "
                    "protection")
            raw = {"lockout_threshold": 0}
        elif kind == "expiry":
            days = self.rng.choice((30, 45, 60))
            text = (f"Passwords expire every {days} days - forced rotation drives users "
                    "to weaker, predictable passwords")
            raw = {"max_password_age_days": days}
        else:
            text = ("Password complexity requirements are disabled - passwords may be "
                    "single dictionary words")
            raw = {"complexity_enabled": False}

        return self._make(
            Severity.HIGH,
            finding_id=self._next_id("PWD"),
            source=FindingSource.PASSWORD_POLICY,
            description=text,
            raw_data=raw,
        )

    # ------------------------------------------------------------------

    @property
    def _builders(self) -> dict:
        return {
            "failed_logon":     self._failed_logon,
            "brute_force":      self._brute_force,
            "privilege":        self._privilege,
            "lockout":          self._lockout,
            "audit_policy":     self._audit_policy,
            "stale_accounts":   self._stale_accounts,
            "privileged_group": self._privileged_group,
            "shared_account":   self._shared_account,
            "password_policy":  self._password_policy,
        }

    def generate(self) -> list[Finding]:
        """Build `count` findings, drawn according to the profile's weights."""
        weights = self.profile["weights"]
        kinds = [k for k, w in weights.items() if w > 0]
        if not kinds:                                     # pragma: no cover
            return []
        pool_weights = [weights[k] for k in kinds]

        findings = []
        # Some findings describe a configuration rather than an event, and an
        # organization has exactly one password policy - so those are capped.
        once_only = {"password_policy", "audit_policy"}
        used_once = set()

        while len(findings) < self.count:
            kind = self.rng.choices(kinds, weights=pool_weights, k=1)[0]
            if kind in once_only:
                if kind in used_once:
                    continue
                used_once.add(kind)
            findings.append(self._builders[kind]())

        findings.sort(key=lambda f: f.finding_id)
        return findings

    def generate_dicts(self) -> list[dict]:
        return [f.model_dump(mode="json") for f in self.generate()]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="SecureForGood - synthetic security finding generator",
        epilog="All addresses are RFC 5737 documentation ranges; nothing here is real.",
    )
    parser.add_argument("--profile", default=DEFAULT_PROFILE,
                        help="Which kind of organization to simulate")
    parser.add_argument("--count", type=int, default=None,
                        help="How many findings (default: the profile's own count)")
    parser.add_argument("--seed", type=int, default=None,
                        help="Seed for reproducible output")
    parser.add_argument("--out", default=None,
                        help="Write here instead of stdout, e.g. data/findings.json")
    parser.add_argument("--list-profiles", action="store_true",
                        help="Show the available profiles and exit")
    args = parser.parse_args()

    if args.list_profiles:
        print("Available profiles:\n")
        for name, spec in sorted(PROFILES.items()):
            marker = "  (default)" if name == DEFAULT_PROFILE else ""
            print(f"  {name:<14}{marker}")
            print(f"    {spec['blurb']}")
            print(f"    {spec['count']} findings by default\n")
        return

    generator = FindingGenerator(profile=args.profile, seed=args.seed,
                                 count=args.count)
    findings = generator.generate_dicts()

    if args.out:
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump(findings, f, indent=2)
        print(f"[+] {len(findings)} findings written to {path}")
        print(f"    profile: {args.profile}"
              + (f", seed: {args.seed}" if args.seed is not None else ""))
        by_severity = {}
        for item in findings:
            by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
        print("    severity: " + ", ".join(
            f"{k} {v}" for k, v in sorted(by_severity.items())))
        print("\n    Next: python phase3/control_mapper.py --input "
              f"{path} --output data/mapped.json")
    else:
        print(json.dumps(findings, indent=2))


if __name__ == "__main__":
    main()
