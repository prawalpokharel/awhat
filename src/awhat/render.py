"""Turn a Report into text for people or JSON for scripts."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from .model import FOUND, Hop, Match, Report

MAX_CHILDREN = 10
SEPARATOR = " · "

# Used when the terminal cannot encode the box-drawing characters.
ASCII = {"└─ ": "`- ", "├─ ": "|- ", "│  ": "|  ", " · ": " | ", "…": "...", "→": "->"}


def _line(hop: Hop) -> str:
    parts = [hop.id, hop.kind]
    summary = SEPARATOR.join(s for s in hop.summary if s)
    if summary:
        parts.append(summary)
    return "  ".join(p for p in parts if p)


def _tree(hop: Hop, lines: List[str], prefix: str = "", connector: str = "") -> None:
    lines.append(f"{prefix}{connector}{_line(hop)}")
    if connector:
        prefix += "   " if connector.startswith("└") else "│  "
    shown = hop.children[:MAX_CHILDREN]
    hidden = len(hop.children) - len(shown)
    for index, child in enumerate(shown):
        last = index == len(shown) - 1 and hidden == 0
        _tree(child, lines, prefix, "└─ " if last else "├─ ")
    if hidden > 0:
        lines.append(f"{prefix}└─ … and {hidden} more (use --json to see all)")


def _answer(match: Match) -> Optional[str]:
    """The one-line answer, when it is buried in the tree rather than on its first line."""
    subject = match.subject or match.chain
    if match.status != FOUND or subject is match.chain:
        return None
    label = " ".join(s for s in (subject.kind, subject.id) if s)
    if match.name and match.name != subject.id:
        label += f" ({match.name})"
    return label


def _location(match: Match) -> List[str]:
    region = match.region
    if region and match.az:
        region = f"{region} ({match.az})"
    rows = [
        ("Account", match.account),
        ("Region", region),
        ("VPC", match.vpc),
        ("Subnets" if len(match.subnets) > 1 else "Subnet", match.subnet),
        ("Name", match.name),
    ]
    return [f"{label:<8} {value}" for label, value in rows if value]


def render_text(report: Report, ascii_only: bool = False) -> str:
    lines: List[str] = [f"{report.query}{SEPARATOR}{report.description}"]
    if report.dns is not None:
        if report.dns.addresses:
            dns = "DNS      " + ", ".join(report.dns.addresses)
            if report.dns.canonical:
                dns += f" (CNAME {report.dns.canonical})"
            lines.append(dns)
        elif report.dns.error:
            lines.append(f"DNS      does not resolve from this machine ({report.dns.error})")

    if not report.matches:
        lines.append("")
        lines.append("Not found. " + (report.not_found or "Nothing in this account matches."))
    many = len(report.matches) > 1
    for index, match in enumerate(report.matches, start=1):
        lines.append("")
        answer = _answer(match)
        if many:
            header = SEPARATOR.join(s for s in (f"Match {index} of {len(report.matches)}", match.region, match.vpc) if s)
            lines.append(f"{header} → {answer}" if answer else header)
        elif answer:
            lines.append(f"→ {answer}")
        if many or answer:
            lines.append("")
        _tree(match.chain, lines)
        location = _location(match)
        if location:
            lines.append("")
            lines.extend(location)
        if match.notes:
            lines.append("")
            lines.extend(f"Note: {note}" for note in match.notes)

    trailer = [f"Note: {note}" for note in report.notes]
    if not report.found and report.searched_as:
        who = report.searched_as
        trailer.append(f"Searched as {who.get('arn') or 'unknown identity'} (account {who.get('account') or 'unknown'}).")
    if trailer:
        lines.append("")
        lines.extend(trailer)
    text = "\n".join(lines) + "\n"
    if ascii_only:
        for fancy, plain in ASCII.items():
            text = text.replace(fancy, plain)
    return text


def render_json(report: Report, error: Optional[Dict[str, Any]] = None) -> str:
    document = report.to_dict()
    document["error"] = error
    if error is not None:
        document["status"] = "error"  # not a miss: the lookup did not complete
    return json.dumps(document, indent=2, default=str) + "\n"
