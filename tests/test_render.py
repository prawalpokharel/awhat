import json

from awhat.model import DnsAnswer, Hop, Match, Report
from awhat.render import render_json, render_text


def test_tree_uses_one_line_per_hop_with_branches():
    root = Hop("load balancer", "lb", ["active"])
    group = root.add(Hop("target group", "tg", ["HTTP:80"]))
    group.add(Hop("EC2 instance", "i-1", ["healthy"]))
    group.add(Hop("EC2 instance", "i-2", ["unhealthy"]))
    root.add(Hop("target group", "tg-2", []))
    report = Report("lb.example.com", "hostname", "hostname", matches=[Match(chain=root, region="us-east-1")])

    assert render_text(report) == (
        "lb.example.com · hostname\n"
        "\n"
        "lb  load balancer  active\n"
        "├─ tg  target group  HTTP:80\n"
        "│  ├─ i-1  EC2 instance  healthy\n"
        "│  └─ i-2  EC2 instance  unhealthy\n"
        "└─ tg-2  target group\n"
        "\n"
        "Region   us-east-1\n"
    )


def test_long_lists_are_truncated_in_text_but_complete_in_json():
    root = Hop("target group", "tg", [])
    for index in range(14):
        root.add(Hop("target", f"10.0.0.{index}", ["healthy"]))
    report = Report("x", "arn", "ARN", matches=[Match(chain=root)])

    text = render_text(report)
    assert "10.0.0.9" in text and "10.0.0.10" not in text
    assert "└─ … and 4 more (use --json to see all)" in text
    assert len(json.loads(render_json(report))["matches"][0]["chain"]["children"]) == 14


def test_notes_and_dns_lines():
    match = Match(chain=Hop("thing", "t-1", []), notes=["match note"])
    report = Report("h.example.com", "hostname", "hostname", matches=[match], notes=["report note"])
    report.dns = DnsAnswer(addresses=["1.2.3.4"], canonical="edge.example.net")

    text = render_text(report)

    assert "DNS      1.2.3.4 (CNAME edge.example.net)" in text
    assert text.index("Note: match note") < text.index("Note: report note")


def test_report_note_does_not_repeat_itself():
    report = Report("x", "ipv4", "private IPv4 address")
    report.note("same")
    report.note("same")
    assert report.notes == ["same"]
