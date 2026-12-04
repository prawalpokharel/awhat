"""Test harness: stubbed boto3 clients, fake DNS, and no way to reach real AWS.

Every client is built with dummy credentials and wrapped in a botocore Stubber,
which validates each request and response against the real service model and
raises on any call that was not queued. Nothing here reads the user's AWS
configuration: the autouse fixture below points the SDK at empty files.
"""

from __future__ import annotations

import os
import socket
from typing import Any, Dict, Iterable, Optional, Tuple

import boto3
import pytest
from botocore.stub import Stubber

from awhat.context import AwsContext
from awhat.model import DnsAnswer

ACCOUNT = "123456789012"
REGION = "us-east-1"


@pytest.fixture(autouse=True)
def isolate_from_real_aws(monkeypatch, tmp_path):
    """Remove every AWS setting from the environment for the test's duration."""
    for variable in list(os.environ):
        if variable.startswith("AWS_") or variable.startswith("BOTO_"):
            monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    # botocore's legacy provider reads ~/.boto, so move HOME as well.
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))

    def refuse(self, address, *args, **kwargs):
        raise AssertionError(f"test tried to open a real network connection to {address!r}")

    # Belt and braces: even a bug in the stubbing cannot reach the network.
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)

    def refuse_dns(host, *args, **kwargs):
        raise AssertionError(f"test tried a real DNS lookup for {host!r}")

    monkeypatch.setattr(socket, "getaddrinfo", refuse_dns)


class FakeAws:
    """An AwsContext whose clients are all stubbed."""

    def __init__(self, regions: Iterable[str] = (REGION,), all_regions: bool = False):
        self._session = boto3.Session(
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            region_name=REGION,
        )
        self._stubs: Dict[Tuple[str, str], Stubber] = {}
        self._clients: Dict[Tuple[str, str], Any] = {}
        self.dns_table: Dict[str, DnsAnswer] = {}
        self.dns_queries: list = []
        regions = list(regions)
        self.ctx = AwsContext(
            regions=regions,
            all_regions=all_regions,
            client_factory=self._client,
            dns_resolver=self._dns,
            default_region=regions[0] if regions else None,
        )

    def _client(self, service: str, region: str) -> Any:
        key = (service, region)
        if key not in self._clients:
            client = self._session.client(service, region_name=region)
            stub = Stubber(client)
            stub.activate()
            self._clients[key] = client
            self._stubs[key] = stub
        return self._clients[key]

    def _dns(self, hostname: str) -> DnsAnswer:
        self.dns_queries.append(hostname)
        return self.dns_table.get(hostname, DnsAnswer(error="Name or service not known"))

    def dns(self, hostname: str, *addresses: str, canonical: Optional[str] = None) -> None:
        self.dns_table[hostname] = DnsAnswer(addresses=list(addresses), canonical=canonical)

    def stub(self, service: str, region: str = REGION) -> Stubber:
        self._client(service, region)
        return self._stubs[(service, region)]

    def expect(
        self,
        service: str,
        method: str,
        response: Dict[str, Any],
        params: Optional[Dict[str, Any]] = None,
        region: str = REGION,
    ) -> None:
        """Queue one response; with `params`, also assert the exact request."""
        self.stub(service, region).add_response(method, response, params)

    def fail(self, service: str, method: str, code: str, message: str = "nope", region: str = REGION) -> None:
        self.stub(service, region).add_client_error(method, service_error_code=code, service_message=message)

    def caller(self, account: str = ACCOUNT, role: str = "dev") -> None:
        """Queue the sts:GetCallerIdentity answer awhat asks for after a miss."""
        self.expect(
            "sts",
            "get_caller_identity",
            {"Account": account, "Arn": f"arn:aws:sts::{account}:assumed-role/{role}/me", "UserId": "AROAEXAMPLE:me"},
            {},
        )

    def assert_all_used(self) -> None:
        for stub in self._stubs.values():
            stub.assert_no_pending_responses()


@pytest.fixture
def aws():
    fake = FakeAws()
    yield fake
    fake.assert_all_used()


@pytest.fixture
def make_aws():
    """Build a FakeAws with custom regions; all queued responses must be used."""
    created = []

    def factory(**kwargs: Any) -> FakeAws:
        fake = FakeAws(**kwargs)
        created.append(fake)
        return fake

    yield factory
    for fake in created:
        fake.assert_all_used()
