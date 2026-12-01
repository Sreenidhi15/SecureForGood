"""
remediation.py
==============
Plain-English remediation guidance for NIST SP 800-53 Rev 5 controls.

A gap report that only says "AC-7: GAP, risk 8.6" is useless to the people
this tool is built for. Every gap therefore carries one concrete sentence
that an IT volunteer or an office manager can actually act on.

Guidance is looked up by exact control ID first, then by control family,
so an unlisted control still gets useful family-level advice instead of a
blank cell.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Control-specific guidance for the controls this tool commonly flags
# ---------------------------------------------------------------------------

CONTROL_GUIDANCE: dict[str, str] = {
    "AC-2": "Review every user account quarterly and disable accounts for people who have left.",
    "AC-3": "Make sure files and shares are readable only by the staff who need them for their job.",
    "AC-6": "Remove administrator rights from day-to-day accounts; give admins a separate account for admin work.",
    "AC-7": "Lock an account automatically after five failed sign-in attempts.",
    "AC-8": "Show an approved use notice on the sign-in screen before anyone logs in.",
    "AC-11": "Lock screens automatically after 15 minutes of inactivity.",
    "AC-17": "Require multifactor authentication and encryption for all remote access, including VPN and remote desktop.",
    "AC-19": "Require a PIN or passcode and remote wipe on phones and tablets that reach organizational data.",
    "AU-2": "Turn on security auditing for sign-ins, privilege use and policy changes on every server.",
    "AU-3": "Make sure log entries record who, what, when and from where.",
    "AU-6": "Have someone review security logs weekly, or forward them to a service that reviews them for you.",
    "AU-9": "Protect logs from deletion by sending a copy to storage that ordinary admins cannot erase.",
    "AU-11": "Keep security logs for at least one year.",
    "CM-2": "Write down a known-good configuration for servers and workstations and keep it current.",
    "CM-6": "Apply a hardening baseline such as the CIS Benchmarks to Windows systems.",
    "CM-7": "Turn off services, features and ports that the organization does not actually use.",
    "CM-8": "Keep an up-to-date inventory of every computer, server and device on the network.",
    "CP-9": "Back up critical data daily, keep one copy offline, and test a restore every quarter.",
    "CP-10": "Document and rehearse how the organization gets back online after ransomware or hardware failure.",
    "IA-2": "Require multifactor authentication for all staff, and especially for administrators.",
    "IA-4": "Give every person their own named account; retire shared logins.",
    "IA-5": "Require passphrases of at least 12 characters and check them against known breached password lists.",
    "IR-4": "Write a one-page incident response plan that says who to call and what to do first.",
    "IR-6": "Know in advance which incidents must be reported, to whom, and within what deadline.",
    "MP-6": "Wipe or destroy drives before disposing of or donating old equipment.",
    "PS-4": "Disable all accounts and collect equipment on an employee's or volunteer's last day.",
    "RA-5": "Run a vulnerability scan monthly and fix anything rated high or critical.",
    "SC-7": "Put a firewall between the internet and internal systems, and close ports nothing uses.",
    "SC-8": "Require HTTPS and encrypted directory connections so credentials never travel in clear text.",
    "SC-13": "Use current, supported encryption; retire anything relying on SHA-1, DES or RC4.",
    "SC-28": "Turn on full-disk encryption (BitLocker) for laptops and servers holding sensitive records.",
    "SI-2": "Enable automatic updates and install security patches within 30 days of release.",
    "SI-3": "Run supported antivirus or endpoint protection on every machine and confirm it is reporting in.",
    "SI-4": "Enable alerting for unusual sign-ins and privilege changes so someone finds out quickly.",
    "SI-12": "Delete records you no longer need; data you do not keep cannot be stolen.",
}

# ---------------------------------------------------------------------------
# Family-level fallback guidance
# ---------------------------------------------------------------------------

FAMILY_GUIDANCE: dict[str, str] = {
    "AC": "Document who may access which systems, and review those permissions regularly.",
    "AT": "Give all staff and volunteers short annual security awareness training.",
    "AU": "Turn on logging, keep the logs, and have someone look at them.",
    "CA": "Reassess security controls on a set schedule and record the results.",
    "CM": "Control and document changes to system configuration.",
    "CP": "Plan and practice how the organization keeps operating after an outage.",
    "IA": "Make sure every person and service proves who they are before gaining access.",
    "IR": "Prepare, in writing, for how to detect, report and recover from a security incident.",
    "MA": "Control who performs maintenance on systems and keep a record of it.",
    "MP": "Protect, label and securely dispose of storage media and paper records.",
    "PE": "Keep servers and network gear in a locked room with controlled access.",
    "PL": "Maintain a written security plan and acceptable use rules.",
    "PM": "Assign someone responsibility for the security program, even part time.",
    "PS": "Screen staff appropriately and remove access promptly when roles change.",
    "RA": "Identify your most sensitive data and the realistic threats to it, in writing.",
    "SA": "Set security expectations for vendors and the software you buy.",
    "SC": "Protect data in transit and at rest, and separate systems that do not need to talk.",
    "SI": "Keep systems patched, protected from malware, and monitored for problems.",
    "SR": "Know where your hardware and software come from and keep that record current.",
}

GENERIC_GUIDANCE = (
    "Assign an owner for this control, document how it is handled today, "
    "and close the difference against the NIST requirement."
)


def recommend(control_id: str, status: str = "GAP") -> str:
    """
    Return one plain-English remediation sentence for a control.

    A PARTIAL status means some evidence exists, so the advice is framed as
    finishing and documenting the work rather than starting it.
    """
    guidance = CONTROL_GUIDANCE.get(control_id.upper())
    if guidance is None:
        family = control_id.split("-")[0].upper()
        guidance = FAMILY_GUIDANCE.get(family, GENERIC_GUIDANCE)

    if status.upper() == "PARTIAL":
        return f"Partially in place - finish and document it: {guidance[0].lower() + guidance[1:]}"
    if status.upper() == "MET":
        return f"In place - keep it that way: {guidance[0].lower() + guidance[1:]}"
    return guidance
