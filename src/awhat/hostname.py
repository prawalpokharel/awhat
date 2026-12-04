"""Hostname -> DNS and Route 53 -> alias target -> load balancer -> targets."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .arn import rds_cluster_match, rds_instance_match
from .classify import Target, is_internal_address
from .context import AwsContext, split_regions, widen_hint
from .elb import classic_match, lb_by_dns, lb_match
from .errors import RegionError, UsageError
from .ip import lookup_ip
from .model import FOUND, NOT_IN_ACCOUNT, NOT_LOOKED_UP, Hop, Match, Report
from .resource_id import lookup_resource_id

MAX_DEPTH = 5
MAX_ADDRESSES = 4
MAX_WILDCARD_LEVELS = 6
_FOLLOWED_TYPES = ("A", "AAAA", "CNAME")
_REGION = r"[a-z]{2}(?:-[a-z]+)+-\d"

_ELB_RE = re.compile(
    rf"^(?:dualstack\.|ipv6\.)?[a-z0-9-]+\.(?:(?P<r1>{_REGION})\.elb|elb\.(?P<r2>{_REGION}))"
    r"\.amazonaws\.com(?:\.cn)?$"
)
_RDS_RE = re.compile(
    rf"^(?P<id>[a-z0-9-]+)\.(?P<hash>[a-z0-9-]+)\.(?P<region>{_REGION})\.rds\.amazonaws\.com(?:\.cn)?$"
)
_EC2_PUBLIC_RE = re.compile(
    rf"^ec2-(\d+)-(\d+)-(\d+)-(\d+)\.(?:compute-1|(?P<region>{_REGION})\.compute)\.amazonaws\.com(?:\.cn)?$"
)
_EC2_PRIVATE_RE = re.compile(
    rf"^ip-(\d+)-(\d+)-(\d+)-(\d+)\.(?:ec2\.internal|(?P<region>{_REGION})\.compute\.internal)$"
)
_EC2_RESOURCE_RE = re.compile(
    rf"^(?P<id>i-[0-9a-f]{{8}}(?:[0-9a-f]{{9}})?)\.(?:ec2\.internal|(?P<region>{_REGION})\.compute\.internal)$"
)
_APIGW_RE = re.compile(rf"^(?P<id>[a-z0-9-]+)\.execute-api\.(?P<region>{_REGION})\.amazonaws\.com$")
_S3_WEBSITE_RE = re.compile(
    rf"^(?:(?P<bucket>.+)\.)?s3-website[.-](?P<region>{_REGION})\.amazonaws\.com(?:\.cn)?$"
)
_VPCE_RE = re.compile(rf"^(?P<id>vpce-[0-9a-f]+)-[a-z0-9-]+\..*\.(?P<region>{_REGION})\.vpce\.amazonaws\.com$")


@dataclass(frozen=True)
class Endpoint:
    """A hostname that AWS itself hands out, and what it tells us."""

    kind: str
    name: str
    region: Optional[str] = None
    ident: str = ""


def _clean(name: str) -> str:
    return name.rstrip(".").lower().replace("\\052", "*")


def identify_endpoint(name: str) -> Optional[Endpoint]:
    """Recognise AWS-issued hostnames from their shape alone."""
    name = _clean(name)
    match = _ELB_RE.match(name)
    if match:
        return Endpoint("elb", name, match.group("r1") or match.group("r2"))
    if name.endswith(".cloudfront.net"):
        return Endpoint("cloudfront", name, None, name.split(".")[0])
    match = _RDS_RE.match(name)
    if match:
        suffix = match.group("hash")
        if suffix.startswith("cluster-custom-"):
            kind = "rds-custom-endpoint"
        elif suffix.startswith("cluster-"):
            kind = "rds-cluster"
        elif suffix.startswith("proxy-"):
            kind = "rds-proxy"
        else:
            kind = "rds-instance"
        return Endpoint(kind, name, match.group("region"), match.group("id"))
    for pattern, kind in ((_EC2_PUBLIC_RE, "ec2-public-dns"), (_EC2_PRIVATE_RE, "ec2-private-dns")):
        match = pattern.match(name)
        if match:
            address = ".".join(match.group(i) for i in range(1, 5))
            try:
                ipaddress.ip_address(address)
            except ValueError:
                continue
            return Endpoint(kind, name, match.group("region") or "us-east-1", address)
    match = _EC2_RESOURCE_RE.match(name)
    if match:
        return Endpoint("ec2-resource-dns", name, match.group("region") or "us-east-1", match.group("id"))
    match = _APIGW_RE.match(name)
    if match:
        return Endpoint("api-gateway", name, match.group("region"), match.group("id"))
    match = _S3_WEBSITE_RE.match(name)
    if match:
        return Endpoint("s3-website", name, match.group("region"), match.group("bucket") or "")
    match = _VPCE_RE.match(name)
    if match:
        return Endpoint("vpc-endpoint", name, match.group("region"), match.group("id"))
    if name.endswith(".elasticbeanstalk.com"):
        return Endpoint("elastic-beanstalk", name)
    if name.endswith(".awsglobalaccelerator.com"):
        return Endpoint("global-accelerator", name)
    return None


# Endpoint kinds awhat recognises but has no lookup for.
LABELS = {
    "api-gateway": "API Gateway endpoint",
    "s3-website": "S3 static website endpoint",
    "vpc-endpoint": "VPC endpoint",
    "elastic-beanstalk": "Elastic Beanstalk environment",
    "global-accelerator": "Global Accelerator",
    "rds-proxy": "RDS Proxy",
    "rds-custom-endpoint": "Aurora custom endpoint",
}

# Endpoint kinds awhat looks up, and how it describes the hostname.
LOOKED_UP = {
    "elb": "load balancer DNS name",
    "cloudfront": "CloudFront domain name",
    "rds-instance": "RDS instance endpoint",
    "rds-cluster": "RDS cluster endpoint",
    "ec2-public-dns": "EC2 public DNS name",
    "ec2-private-dns": "EC2 private DNS name",
    "ec2-resource-dns": "EC2 private DNS name",
}


class Tracer:
    """Follows names and addresses, remembering what it has already resolved."""

    def __init__(self, ctx: AwsContext, report: Report):
        self.ctx = ctx
        self.report = report
        self.regions_used: List[str] = []
        self.regions_skipped: List[str] = []
        self.failures: List[RegionError] = []
        self._all_zones: Optional[List[Dict[str, Any]]] = None
        self._names: Dict[str, List[Match]] = {}

    def _record_regions(self, searched: Sequence[Optional[str]], skipped: Sequence[str] = ()) -> None:
        for region in searched:
            if region and region not in self.regions_used:
                self.regions_used.append(region)
        for region in skipped:
            if region not in self.regions_skipped:
                self.regions_skipped.append(region)

    # ------------------------------------------------------------- endpoints

    def follow_endpoint(self, endpoint: Endpoint, nested: bool = True) -> List[Match]:
        """Look up an AWS-issued hostname.

        When `nested` (the name was reached through a DNS record), a failed
        lookup becomes a placeholder with a note. At the top level it raises,
        because nothing else was found to show.
        """
        self._record_regions([endpoint.region])
        try:
            looked_up = self._look_up(endpoint)
        except RegionError as exc:
            if not nested:
                raise
            self.failures.append(exc)
            return [
                Match(
                    chain=Hop(LOOKED_UP.get(endpoint.kind, endpoint.kind), endpoint.name, ["details not shown"]),
                    region=endpoint.region,
                    status=NOT_LOOKED_UP,
                    notes=[f"Could not look up {endpoint.name}: {exc.reason}."],
                )
            ]
        if looked_up is not None:
            return looked_up
        label = LABELS.get(endpoint.kind, endpoint.kind)
        return [
            Match(
                chain=Hop(label, endpoint.ident or endpoint.name, ["recognised from the hostname, not looked up"]),
                region=endpoint.region,
                status=NOT_LOOKED_UP,
                notes=[f"Recognised from its name as: {label}. awhat has no lookup for this kind of endpoint yet."],
            )
        ]

    def _look_up(self, endpoint: Endpoint) -> Optional[List[Match]]:
        ctx = self.ctx
        region = endpoint.region or ""
        if endpoint.kind == "elb":
            found = lb_by_dns(ctx, region, endpoint.name)
            if found is None:
                return [self._absent("load balancer", endpoint.name, region)]
            generation, balancer = found
            return [lb_match(ctx, region, balancer) if generation == "v2" else classic_match(ctx, region, balancer)]
        if endpoint.kind == "cloudfront":
            return [self._cloudfront(endpoint)]
        if endpoint.kind == "rds-instance":
            response = ctx.find("rds", region, "describe_db_instances", DBInstanceIdentifier=endpoint.ident)
            # The identifier alone also matches a same-named database in this
            # account when the hostname belongs to another one, so compare
            # the full endpoint name.
            for database in (response or {}).get("DBInstances", []):
                if _clean((database.get("Endpoint") or {}).get("Address") or "") == endpoint.name:
                    return [rds_instance_match(region, database)]
            return [self._absent("RDS instance", endpoint.ident, region)]
        if endpoint.kind == "rds-cluster":
            response = ctx.find("rds", region, "describe_db_clusters", DBClusterIdentifier=endpoint.ident)
            for cluster in (response or {}).get("DBClusters", []):
                endpoints = (cluster.get("Endpoint"), cluster.get("ReaderEndpoint"))
                if endpoint.name in [_clean(name) for name in endpoints if name]:
                    return [rds_cluster_match(region, cluster)]
            return [self._absent("RDS cluster", endpoint.ident, region)]
        if endpoint.kind in ("ec2-public-dns", "ec2-private-dns"):
            return self.follow_address(endpoint.ident, [region])
        if endpoint.kind == "ec2-resource-dns":
            matches, failures = lookup_resource_id(ctx, "i", endpoint.ident, [region])
            if failures and not matches:
                raise failures[0]
            return matches or [self._absent("EC2 instance", endpoint.ident, region)]
        return None

    def _absent(self, label: str, ident: str, region: str) -> Match:
        return Match(
            chain=Hop(label, ident, ["not in this account"]),
            region=region,
            status=NOT_IN_ACCOUNT,
            notes=[
                f"No {label} matching {ident} in {region} for this account. "
                "It probably belongs to another account (try --profile)."
            ],
        )

    def _cloudfront(self, endpoint: Endpoint) -> Match:
        for distribution in self.ctx.pages(
            "cloudfront", None, "list_distributions", "DistributionList.Items"
        ):
            if _clean(distribution.get("DomainName", "")) != endpoint.name:
                continue
            aliases = (distribution.get("Aliases") or {}).get("Items") or []
            hop = Hop(
                "CloudFront distribution",
                distribution.get("Id", "?"),
                [s for s in (distribution.get("Status"), ", ".join(aliases[:3])) if s],
                {"arn": distribution.get("ARN"), "domain_name": distribution.get("DomainName"), "aliases": aliases},
            )
            for origin in (distribution.get("Origins") or {}).get("Items") or []:
                hop.add(Hop("origin", origin.get("DomainName", "?"), [origin.get("Id", "")]))
            arn_parts = (distribution.get("ARN") or "").split(":")
            return Match(
                chain=hop,
                account=arn_parts[4] if len(arn_parts) > 5 else None,
                region="global",
                name=distribution.get("Comment") or None,
            )
        return Match(
            chain=Hop("CloudFront distribution", endpoint.name, ["not in this account"]),
            region="global",
            status=NOT_IN_ACCOUNT,
            notes=["No CloudFront distribution in this account has that domain name (try --profile)."],
        )

    # ------------------------------------------------------------- addresses

    def follow_address(self, address: str, regions: Optional[List[str]] = None) -> List[Match]:
        """Trace one IP address; always returns at least a placeholder match."""
        try:
            address = str(ipaddress.ip_address(address.strip()))
        except ValueError:
            return [Match(chain=Hop("record value", address, ["not an IP address"]), status=NOT_LOOKED_UP)]
        try:
            search = regions or self.ctx.regions()
        except UsageError:
            self.report.note(
                "Addresses were not traced because no region is configured "
                "(pass --region or --all-regions)."
            )
            return [Match(chain=Hop("IP address", address, ["not traced: no region"]), status=NOT_LOOKED_UP)]
        matches, notes, failures = lookup_ip(self.ctx, address, is_internal_address(address), search)
        searched, skipped = split_regions(search, failures)
        self._record_regions(searched, skipped)
        for note in notes:
            self.report.note(note)
        if matches:
            return matches
        if not searched:
            # Every region failed, so nothing is known about this address.
            self.failures.extend(failures)
            return [Match(chain=Hop("IP address", address, ["not traced"]), status=NOT_LOOKED_UP)]
        where = ", ".join(searched) if len(searched) <= 3 else f"{len(searched)} regions"
        placeholder = Match(
            chain=Hop("IP address", address, [f"no network interface in {where}"]),
            status=NOT_IN_ACCOUNT,
        )
        placeholder.chain.attrs["unresolved"] = True
        return [placeholder]

    # -------------------------------------------------------------- route 53

    def zones_for(self, fqdn: str) -> List[Dict[str, Any]]:
        """Hosted zones that could hold a record for this name, most specific first."""
        if self._all_zones is None:
            self._all_zones = list(self.ctx.pages("route53", None, "list_hosted_zones", "HostedZones"))
        zones = []
        for zone in self._all_zones:
            zone_name = _clean(zone.get("Name", ""))
            if fqdn == zone_name or fqdn.endswith("." + zone_name):
                zones.append(zone)
        zones.sort(key=lambda z: len(_clean(z.get("Name", ""))), reverse=True)
        return zones

    def _list(self, zone: Dict[str, Any], start: str, limit: int = 50) -> List[Dict[str, Any]]:
        """Record sets in the zone, in Route 53's order, from `start` onwards."""
        response = self.ctx.call(
            "route53",
            None,
            "list_resource_record_sets",
            HostedZoneId=zone["Id"],
            StartRecordName=start.replace("*", "\\052") + ".",
            MaxItems=str(limit),
        )
        return response.get("ResourceRecordSets", [])

    def records_in(self, zone: Dict[str, Any], fqdn: str, wildcards: bool = True) -> List[Dict[str, Any]]:
        """A, AAAA and CNAME record sets for the name, or for the wildcard covering it.

        Follows the DNS wildcard rules (RFC 4592). A wildcard applies only when
        the name itself does not exist, and only the wildcard directly under
        the closest ancestor that does exist: `*.example.com` does not cover
        `v2.api.example.com` when anything exists at or under `api.example.com`.
        """
        zone_name = _clean(zone.get("Name", ""))
        listed = self._list(zone, fqdn)
        exact = [record for record in listed if _clean(record.get("Name", "")) == fqdn]
        if exact:
            return [record for record in exact if record.get("Type") in _FOLLOWED_TYPES]
        if not wildcards or _first_is_under(listed, fqdn):
            return []  # the name exists only as the parent of other names
        ancestor = fqdn
        for _ in range(MAX_WILDCARD_LEVELS):
            if ancestor == zone_name or "." not in ancestor:
                break
            ancestor = ancestor.split(".", 1)[1]
            wildcard = "*." + ancestor
            listed = self._list(zone, wildcard)
            covering = [record for record in listed if _clean(record.get("Name", "")) == wildcard]
            if covering:
                return [record for record in covering if record.get("Type") in _FOLLOWED_TYPES]
            if ancestor == zone_name:
                break
            # No wildcard here. If this ancestor exists, DNS stops at it and
            # no wildcard further up applies.
            if _first_is_under(listed, ancestor):
                return []
            at_ancestor = self._list(zone, ancestor, limit=1)
            if at_ancestor and _clean(at_ancestor[0].get("Name", "")) == ancestor:
                return []
        return []

    def find_records(self, fqdn: str) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
        """Records for the name in every hosted zone that could answer for it.

        Public and private zones are considered separately, so a split public
        and private pair both show. Within each, the most specific zone is the
        one DNS normally asks; a shorter zone contributes only a record for the
        exact name, never a wildcard, because its wildcard does not reach into
        a name that has a zone of its own.
        """
        found: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
        longest: Dict[bool, int] = {}
        for zone in self.zones_for(fqdn):
            private = bool((zone.get("Config") or {}).get("PrivateZone"))
            length = len(_clean(zone.get("Name", "")))
            most_specific = longest.setdefault(private, length) == length
            found.extend((zone, record) for record in self.records_in(zone, fqdn, wildcards=most_specific))
        return found

    def record_match(self, zone: Dict[str, Any], record: Dict[str, Any], trail: Tuple[str, ...]) -> Match:
        zone_id = zone.get("Id", "").split("/")[-1]
        private = (zone.get("Config") or {}).get("PrivateZone")
        alias = record.get("AliasTarget")
        kind = f"{record.get('Type')} alias" if alias else str(record.get("Type"))
        summary = [kind, f"zone {_clean(zone.get('Name', ''))}", "private zone" if private else "public zone"]
        if record.get("SetIdentifier"):
            policy = _routing_policy(record)
            summary.append(f"{policy} '{record['SetIdentifier']}'" if policy else f"set '{record['SetIdentifier']}'")
        hop = Hop(
            "Route 53 record",
            _clean(record.get("Name", "")),
            summary,
            {"type": record.get("Type"), "hosted_zone_id": zone_id, "private_zone": bool(private), "alias": bool(alias)},
        )
        match = Match(chain=hop)
        if alias:
            hop.attrs["target"] = _clean(alias.get("DNSName", ""))
            behind = self.follow_name(_clean(alias.get("DNSName", "")), trail)
        elif record.get("Type") == "CNAME":
            values = [_clean(r.get("Value", "")) for r in record.get("ResourceRecords", [])]
            hop.attrs["target"] = values[0] if values else None
            behind = self.follow_name(values[0], trail) if values else []
        else:
            values = [r.get("Value", "") for r in record.get("ResourceRecords", [])]
            hop.attrs["values"] = values
            behind = []
            for value in values[:MAX_ADDRESSES]:
                behind.extend(self.follow_address(value))
            if len(values) > MAX_ADDRESSES:
                match.note(f"{len(values)} addresses in this record; traced the first {MAX_ADDRESSES}.")
        _attach(match, behind)
        return match

    def follow_name(self, name: str, trail: Tuple[str, ...]) -> List[Match]:
        """Follow a DNS name that a record points at.

        `trail` is the chain of names that led here, which is what stops a
        loop. Results are cached, so an A and an AAAA alias to the same load
        balancer look it up once and both show it.
        """
        name = _clean(name)
        if name in trail or len(trail) > MAX_DEPTH:
            return [Match(chain=Hop("DNS name", name, ["not followed further"]), status=NOT_LOOKED_UP)]
        if name not in self._names:
            self._names[name] = self._resolve_name(name, trail + (name,))
        return self._names[name]

    def _resolve_name(self, name: str, trail: Tuple[str, ...]) -> List[Match]:
        endpoint = identify_endpoint(name)
        if endpoint is not None:
            return self.follow_endpoint(endpoint)
        try:
            records = self.find_records(name)
        except RegionError as exc:
            return [
                Match(
                    chain=Hop("DNS name", name, ["not followed"]),
                    status=NOT_LOOKED_UP,
                    notes=[f"Could not look up {name} in Route 53: {exc.reason}."],
                )
            ]
        if records:
            return [self.record_match(zone, record, trail) for zone, record in records]
        return [
            Match(
                chain=Hop("DNS name", name, ["outside this account's Route 53 zones"]),
                status=NOT_LOOKED_UP,
            )
        ]


def _first_is_under(listed: Sequence[Dict[str, Any]], name: str) -> bool:
    """True when the first record set listed is a descendant of `name`."""
    return bool(listed) and _clean(listed[0].get("Name", "")).endswith("." + name)


def _attach(match: Match, behind: Sequence[Match]) -> None:
    """Hang what was found behind a record under it, and inherit its location."""
    confirmed = [item for item in behind if item.status == FOUND]
    for item in behind:
        match.chain.add(item.chain)
        for note in item.notes:
            match.note(note)
    for item in confirmed or behind:
        match.fill_from(item)
    if confirmed:
        match.subject = confirmed[0].subject


def _routing_policy(record: Dict[str, Any]) -> str:
    if "Weight" in record:
        return f"weighted {record['Weight']}"
    if record.get("Failover"):
        return f"failover {record['Failover'].lower()}"
    if record.get("Region"):
        return f"latency {record['Region']}"
    if record.get("GeoLocation"):
        return "geolocation"
    if record.get("MultiValueAnswer"):
        return "multivalue"
    return ""


def _unresolved_addresses(hop: Hop) -> List[str]:
    found = [hop.id] if hop.attrs.get("unresolved") else []
    for child in hop.children:
        found.extend(_unresolved_addresses(child))
    return found


def _only_unresolved(hop: Hop) -> bool:
    """True when the chain is nothing but addresses that no interface here holds."""
    if hop.attrs.get("unresolved"):
        return True
    if hop.kind == "DNS name" and hop.children:
        return all(_only_unresolved(child) for child in hop.children)
    return False


def resolve_hostname(ctx: AwsContext, target: Target) -> Report:
    host = _clean(target.value)
    report = Report(target.raw, target.kind, target.description)
    report.dns = ctx.dns(host)
    tracer = Tracer(ctx, report)

    endpoint = identify_endpoint(host)
    if endpoint is not None:
        label = LABELS.get(endpoint.kind) or LOOKED_UP.get(endpoint.kind, "AWS hostname")
        report.description = f"hostname ({label})"
        report.matches = tracer.follow_endpoint(endpoint, nested=False)
        if tracer.failures and report.status != FOUND:
            raise tracer.failures[0]
        _finish(ctx, tracer, report, host, from_endpoint=True)
        return report

    records: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    route53_failure: Optional[RegionError] = None
    try:
        records = tracer.find_records(host)
    except RegionError as exc:
        route53_failure = exc
        report.note(f"Route 53 was not searched: {exc.reason}.")
    report.matches = [tracer.record_match(zone, record, (host,)) for zone, record in records]

    if not report.matches:
        report.matches = _from_dns(tracer, host, report)
        if route53_failure is not None and report.status != FOUND:
            # Route 53 could not be read and nothing else answered, so this is
            # an AWS problem, not a miss.
            raise route53_failure

    _finish(ctx, tracer, report, host, from_endpoint=False)
    return report


def _from_dns(tracer: Tracer, host: str, report: Report) -> List[Match]:
    """No Route 53 record in this account: go by what the local resolver says."""
    answer = report.dns
    if answer is None or (not answer.addresses and not answer.canonical):
        return []
    behind: List[Match] = []
    summary: List[str] = ["no Route 53 record in this account"]
    canonical_endpoint = identify_endpoint(answer.canonical) if answer.canonical else None
    if canonical_endpoint is not None:
        summary.append(f"CNAME to {answer.canonical}")
        behind = tracer.follow_endpoint(canonical_endpoint)
    else:
        for address in answer.addresses[:MAX_ADDRESSES]:
            behind.extend(tracer.follow_address(address))
    hop = Hop("DNS name", host, summary, {"addresses": answer.addresses, "canonical": answer.canonical})
    statuses = {item.status for item in behind}
    if FOUND not in statuses:
        if tracer.failures:
            raise tracer.failures[0]  # nothing could be searched: an AWS problem, not a miss
        if canonical_endpoint is None:
            tracer.ctx.regions()  # raises the usual "no region" error if that is why nothing was traced
    status = next((s for s in (FOUND, NOT_IN_ACCOUNT, NOT_LOOKED_UP) if s in statuses), NOT_LOOKED_UP)
    match = Match(chain=hop, status=status)
    _attach(match, behind)
    return [match]


def _finish(ctx: AwsContext, tracer: Tracer, report: Report, host: str, from_endpoint: bool) -> None:
    """Record where awhat looked, and turn "nothing here owns it" into a plain not-found."""
    report.regions = tracer.regions_used or ["global"]
    report.regions_skipped = tracer.regions_skipped
    if report.matches and all(_only_unresolved(match.chain) for match in report.matches):
        addresses: List[str] = []
        for match in report.matches:
            for address in _unresolved_addresses(match.chain):
                if address not in addresses:
                    addresses.append(address)
        hint = "It is probably in another account (try --profile)." if from_endpoint else widen_hint(ctx)
        used = tracer.regions_used
        where = ", ".join(used) if len(used) <= 3 else f"any of the {len(used)} regions searched"
        report.not_found = (
            f"{host} points at {', '.join(addresses)}, but no network interface in this account "
            f"holds that address in {where}. {hint}"
        )
        if not from_endpoint:
            report.not_found += " It may also not be hosted on AWS."
        report.matches = []
    elif not report.matches:
        report.not_found = f"No Route 53 hosted zone in this account has a record for {host}"
        answer = report.dns
        report.not_found += ", and it does not resolve from this machine." if answer and answer.error else "."
