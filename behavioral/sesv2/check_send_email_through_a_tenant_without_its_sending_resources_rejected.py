"""send-email-through-a-tenant-without-its-sending-resources-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-through-a-tenant-without-its-sending-resources-rejected"
GROUP = "tenant-sending"
SERVICES = ["sesv2"]

_BASELINE_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_RECIPIENT = "success@simulator.amazonses.com"


def _verified_baseline_domain(route53, sesv2) -> str:
    """Apex of the public hosted zone carrying the baseline tag, checked verified in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].split("/")[-1]
            tag_set = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _BASELINE_ZONE_TAG not in tag_set["ResourceTagSet"]["Tags"]:
                continue
            apex = zone["Name"].rstrip(".")
            status = sesv2.get_email_identity(EmailIdentity=apex)["VerifiedForSendingStatus"]
            assert status is True, f"baseline domain {apex!r} reads VerifiedForSendingStatus={status!r}"
            return apex
    raise AssertionError(
        "no public hosted zone carries the baseline tag, so there is no verified domain to send from"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _send(sesv2, sender: str, **extra):
    """SendEmail to the success simulator, backing off only on the sending-rate throttle."""
    request = {
        "FromEmailAddress": sender,
        "Destination": {"ToAddresses": [_RECIPIENT]},
        "Content": {
            "Simple": {
                "Subject": {"Data": "tenant sending probe"},
                "Body": {"Text": {"Data": "Sent to the mailbox simulator."}},
            }
        },
        **extra,
    }
    for attempt in range(6):
        try:
            return sesv2.send_email(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(min(2.0, 0.5 * 2**attempt))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {result!r}")


def _converge(read, want, attempts: int = 10):
    """Re-read until ``read()`` equals ``want`` or the attempts run out; return the last value."""
    seen = read()
    for attempt in range(attempts):
        if seen == want:
            break
        time.sleep(min(2.0, 0.25 * 2**attempt))
        seen = read()
    return seen


def _tenant_arns(sesv2, tenant: str) -> set[str]:
    """Every resource ARN associated with ``tenant``, across pages."""
    arns, token = set(), None
    while True:
        page = sesv2.list_tenant_resources(TenantName=tenant, **({"NextToken": token} if token else {}))
        arns.update(r["ResourceArn"] for r in page.get("TenantResources", []))
        token = page.get("NextToken")
        if not token:
            return arns


def _message_id(response) -> str:
    """The MessageId of an accepted send, shape-checked."""
    message_id = response.get("MessageId")
    assert isinstance(message_id, str) and message_id.strip(), (
        f"an accepted send must carry a MessageId; got {message_id!r}"
    )
    return message_id


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """SendEmail naming a tenant is refused while the tenant lacks the named configuration set or the
    identity the From address resolves to (its verified domain), listing exactly what is missing;
    the From address's own identity does not stand in for the domain.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/tenants.html
    """
    sesv2 = ctx.client("sesv2")
    domain = _verified_baseline_domain(ctx.client("route53"), sesv2)
    marker = [{"Key": "sim2real", "Value": CHECK}]

    sender = f"{ctx.unique_name('sim2real-tnsend-')}@{domain}".lower()
    sesv2.create_email_identity(EmailIdentity=sender, Tags=marker)
    ctx.on_cleanup(
        _teardown(lambda: sesv2.delete_email_identity(EmailIdentity=sender), "NotFoundException")
    )
    config_set = ctx.unique_name("sim2real-tnsend-cs-")
    sesv2.create_configuration_set(ConfigurationSetName=config_set, Tags=marker)
    ctx.on_cleanup(
        _teardown(
            lambda: sesv2.delete_configuration_set(ConfigurationSetName=config_set),
            "NotFoundException",
        )
    )
    tenant = ctx.unique_name("sim2real-tnsend-")
    sesv2.create_tenant(TenantName=tenant, Tags=marker)
    ctx.on_cleanup(_teardown(lambda: sesv2.delete_tenant(TenantName=tenant), "NotFoundException"))

    address_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{sender}"
    domain_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:identity/{domain}"
    set_arn = f"arn:aws:ses:{ctx.region}:{ctx.account}:configuration-set/{config_set}"

    def through_tenant(**extra):
        return _send(sesv2, sender, TenantName=tenant, **extra)

    def missing(*arns: str):
        return ("AccessDeniedException", f"Tenant not associated with resources [{', '.join(arns)}].")

    first = _message_id(_send(sesv2, sender, ConfigurationSetName=config_set))

    bare = _refusal(lambda: through_tenant(ConfigurationSetName=config_set))
    assert bare == missing(set_arn, domain_arn), (
        f"a tenant with nothing assigned must refuse the send naming the configuration set and the "
        f"sending domain identity, {missing(set_arn, domain_arn)!r}; got {bare!r}"
    )
    assert _tenant_arns(sesv2, tenant) == set(), "the refused send associated resources with the tenant"

    sesv2.create_tenant_resource_association(TenantName=tenant, ResourceArn=set_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: sesv2.delete_tenant_resource_association(TenantName=tenant, ResourceArn=set_arn),
            "NotFoundException",
        )
    )
    listed = _converge(lambda: _tenant_arns(sesv2, tenant), {set_arn})
    assert listed == {set_arn}, f"ListTenantResources reads {listed!r}, expected only the set"
    narrowed = _converge(
        lambda: _refusal(lambda: through_tenant(ConfigurationSetName=config_set)),
        missing(domain_arn),
    )
    assert narrowed == missing(domain_arn), (
        f"with the set assigned only the domain identity may still be missing, "
        f"{missing(domain_arn)!r}; got {narrowed!r}"
    )

    sesv2.create_tenant_resource_association(TenantName=tenant, ResourceArn=address_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: sesv2.delete_tenant_resource_association(
                TenantName=tenant, ResourceArn=address_arn
            ),
            "NotFoundException",
        )
    )
    listed = _converge(lambda: _tenant_arns(sesv2, tenant), {set_arn, address_arn})
    assert listed == {set_arn, address_arn}, (
        f"ListTenantResources reads {listed!r}, expected the set and the address identity"
    )
    still = _refusal(lambda: through_tenant(ConfigurationSetName=config_set))
    assert still == missing(domain_arn), (
        f"assigning the From address's own identity does not satisfy the tenant: the send resolves "
        f"to the domain identity and must still be refused with {missing(domain_arn)!r}; got {still!r}"
    )
    no_set = _refusal(through_tenant)
    assert no_set == missing(domain_arn), (
        f"a tenant send naming no set must be refused for the domain identity alone, "
        f"{missing(domain_arn)!r}; got {no_set!r}"
    )

    last = _message_id(_send(sesv2, sender, ConfigurationSetName=config_set))
    assert last != first, f"two accepted sends share one MessageId {first!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
