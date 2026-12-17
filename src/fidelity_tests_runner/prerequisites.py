"""What a test declares it needs before it runs: a DNS baseline, or an organization.

A fidelity test tagged ``requires:dns-baseline`` gets a tagged public hosted zone, an SES identity
for its domain and the identity's DKIM records, as the account it was recorded in has. A wire
fidelity test tagged ``phase:org`` gets its ``requires:trusted-access:`` principals trusted by the
emulator's own all-features organization. Other tags need no setup and are ignored here.
"""

import time
import uuid
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from fidelity_tests_runner.contract.facts import (
    PHASE_ORG,
    REQUIRES_DNS_BASELINE,
    account_singletons,
    trusted_access_principals,
)

#: DescribeOrganization's answer for an account that belongs to no organization.
NOT_IN_USE = "AWSOrganizationsNotInUseException"

#: The tag a DNS baseline's public hosted zone carries; a test finds the zone by it.
DNS_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}

#: How long setup waits for the emulator to report the baseline's SES identity verified.
IDENTITY_VERIFY_WAIT_S = 30.0
_VERIFY_POLL_S = 0.5


def _tagged_baseline(route53) -> tuple[str, str] | None:
    """``(zone id, domain)`` of a public hosted zone carrying ``DNS_BASELINE_TAG``, or None."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page.get("HostedZones", []):
            if (zone.get("Config") or {}).get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            tags = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if DNS_BASELINE_TAG in tags.get("ResourceTagSet", {}).get("Tags", []):
                return zone_id, zone["Name"].rstrip(".")
    return None


def _dkim_records(sesv2, domain: str, created: dict[str, Any]) -> list[dict[str, Any]]:
    """The Easy DKIM CNAMEs for ``domain``'s SES identity; none when it reports no tokens."""
    tokens = (created.get("DkimAttributes") or {}).get("Tokens") or (
        sesv2.get_email_identity(EmailIdentity=domain).get("DkimAttributes") or {}
    ).get("Tokens")
    return [
        {
            "Name": f"{token}._domainkey.{domain}",
            "Type": "CNAME",
            "TTL": 1800,
            "ResourceRecords": [{"Value": f"{token}.dkim.amazonses.com"}],
        }
        for token in tokens or ()
    ]


def _change_records(route53, zone_id: str, action: str, records: Iterable[dict[str, Any]]) -> None:
    changes = [{"Action": action, "ResourceRecordSet": record} for record in records]
    route53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": changes})


def _await_verified(sesv2, domain: str) -> None:
    """Poll until ``domain``'s identity is verified for sending, at most the bound; never raises."""
    deadline = time.monotonic() + IDENTITY_VERIFY_WAIT_S
    while True:
        try:
            if sesv2.get_email_identity(EmailIdentity=domain).get("VerifiedForSendingStatus"):
                return
        except (BotoCoreError, ClientError):
            pass
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(_VERIFY_POLL_S, remaining))


@contextmanager
def dns_baseline(client_factory: Callable[[str], Any], name: str) -> Iterator[str]:
    """An emulator's DNS baseline for the block; yields its domain.

    A tagged zone the emulator already holds is used as is. Otherwise this creates the zone, an
    SES (v2) identity for its domain and the identity's DKIM records, waits up to
    ``IDENTITY_VERIFY_WAIT_S`` for the identity to verify, and deletes all three after the block.
    """
    route53, sesv2 = client_factory("route53"), client_factory("sesv2")
    existing = _tagged_baseline(route53)
    if existing:
        yield existing[1]
        return
    domain = f"{name}.example.net"
    zone = route53.create_hosted_zone(Name=domain, CallerReference=str(uuid.uuid4()))
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    identity, records = False, []

    def teardown() -> None:
        """Delete the identity, then its records (a zone with them is not empty), then the zone."""
        if identity:
            sesv2.delete_email_identity(EmailIdentity=domain)
        if records:
            _change_records(route53, zone_id, "DELETE", records)
        route53.delete_hosted_zone(Id=zone_id)

    try:
        route53.change_tags_for_resource(
            ResourceType="hostedzone", ResourceId=zone_id, AddTags=[DNS_BASELINE_TAG]
        )
        created = sesv2.create_email_identity(EmailIdentity=domain)
        identity = True
        records = _dkim_records(sesv2, domain, created)
        if records:
            _change_records(route53, zone_id, "UPSERT", records)
    except BaseException as exc:
        try:
            teardown()
        except Exception as undo:  # the setup error is the one raised
            exc.add_note(f"undoing the DNS baseline failed too: {undo!r}")
        raise
    _await_verified(sesv2, domain)
    try:
        yield domain
    finally:
        teardown()


@contextmanager
def prepare_check(
    tags: Iterable[str],
    client_factory: Callable[[str], Any],
    *,
    unique_name: Callable[[str], str] | None = None,
) -> Iterator[None]:
    """Set up what the test's tags require for the block: its DNS baseline, if tagged."""
    if REQUIRES_DNS_BASELINE not in tuple(tags):
        yield
        return
    name = (unique_name or (lambda p: f"{p}{uuid.uuid4().hex[:12]}"))("sim2real-baseline-")
    with dns_baseline(client_factory, name):
        yield


def declaration_defect(tags: Iterable[str]) -> str | None:
    """Why a wire fidelity test's ``phase:org``, trusted-access or singleton tags are malformed."""
    tags = tuple(tags)
    try:
        principals = trusted_access_principals(tags)
        account_singletons(tags)
    except ValueError as exc:
        return str(exc)
    if principals and PHASE_ORG not in tags:
        return f"requires:trusted-access tags {list(principals)} need {PHASE_ORG}"
    return None


def ensure_organization(
    client_factory: Callable[[str], Any], principals: Iterable[str] = ()
) -> dict[str, Any]:
    """Make the caller's all-features organization trust ``principals``; never creates or deletes.

    The emulator holds the organization; ``NOT_IN_USE`` raises. Enables missing principals and
    returns ``{"enabled": [principal, ...]}``.
    """
    orgs = client_factory("organizations")
    try:
        org = orgs.describe_organization()["Organization"]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != NOT_IN_USE:
            raise
        raise RuntimeError(
            "phase:org: the caller belongs to no organization; the runner creates none, so the "
            "emulator must already hold an all-features organization"
        ) from exc
    if org.get("FeatureSet") != "ALL":
        raise RuntimeError(
            f"phase:org: the organization's feature set is {org.get('FeatureSet')!r}, not 'ALL'; "
            "trusted access needs all features"
        )
    enabled: list[str] = []
    wanted = sorted(set(principals))
    if wanted:
        trusted = {
            entry["ServicePrincipal"]
            for page in orgs.get_paginator("list_aws_service_access_for_organization").paginate()
            for entry in page.get("EnabledServicePrincipals", [])
        }
        for principal in wanted:
            if principal not in trusted:
                orgs.enable_aws_service_access(ServicePrincipal=principal)
                enabled.append(principal)
    return {"enabled": enabled}


@contextmanager
def prepare_fixture(tags: Iterable[str], client_factory: Callable[[str], Any]) -> Iterator[None]:
    """Enable a wire fidelity test's ``phase:org`` trusted access for the block; a bad tag raises.

    A wire fidelity test replays the requests it recorded, so it gets no DNS baseline.
    """
    tags = tuple(tags)
    if defect := declaration_defect(tags):
        raise ValueError(defect)
    if PHASE_ORG in tags:
        ensure_organization(client_factory, trusted_access_principals(tags))
    yield
