"""import-firewall-domains-into-autoallowlist-list-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-firewall-domains-into-autoallowlist-list-rejected"
GROUP = "aal-rejections"
SERVICES = ["route53resolver"]
_TRACE = re.compile(r' Trace Id: "[^"]*"$')


def _gone_ok(undo, *missing: str):
    """Cleanup that runs ``undo`` and treats only the named not-found codes as already done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return go


# Removing an AutoAllowlist rule deletes its managed list and puts the rule group into
# UPDATING for a while; the group can only be deleted once that settles.
_TEARDOWN_S = 600


def _until(probe, what: str) -> None:
    """Poll ``probe`` until it returns True, within the teardown budget."""
    deadline = time.monotonic() + _TEARDOWN_S
    while not probe():
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {_TEARDOWN_S}s")
        time.sleep(2)


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_rule(r53r, group_id: str, threat_id: str, managed_id: str) -> None:
    """Delete the AutoAllowlist rule, then wait until its managed list is gone too."""
    _gone_ok(
        lambda: r53r.delete_firewall_rule(
            FirewallRuleGroupId=group_id, FirewallThreatProtectionId=threat_id
        ),
        "ResourceNotFoundException",
    )()
    _until(
        lambda: _absent(lambda: r53r.get_firewall_domain_list(FirewallDomainListId=managed_id)),
        "removal of the AutoAllowlist managed domain list",
    )


def _drop_group(r53r, group_id: str) -> None:
    """Delete the rule group once it has left UPDATING, and wait until it is gone."""

    def settled() -> bool:
        try:
            got = r53r.get_firewall_rule_group(FirewallRuleGroupId=group_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return got["FirewallRuleGroup"]["Status"] != "UPDATING"

    _until(settled, "the rule group leaving UPDATING")
    _gone_ok(
        lambda: r53r.delete_firewall_rule_group(FirewallRuleGroupId=group_id),
        "ResourceNotFoundException",
    )()
    _until(
        lambda: _absent(lambda: r53r.get_firewall_rule_group(FirewallRuleGroupId=group_id)),
        "deletion of the rule group",
    )


def _without_trace(message: str) -> str:
    """The message without the per-request Trace Id suffix AWS appends."""
    cut = _TRACE.search(message)
    assert cut, f"expected a Trace Id suffix on the message, got {message!r}"
    return message[: cut.start()]


def _refused(fn) -> tuple[str, str]:
    """``(code, message without its Trace Id)`` of the error ``fn`` raises; a success fails."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _without_trace(err.get("Message", ""))
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _settled(r53r, list_id: str) -> dict:
    """The domain list once it leaves IMPORTING/UPDATING."""
    deadline = time.monotonic() + 120
    while True:
        found = r53r.get_firewall_domain_list(FirewallDomainListId=list_id)["FirewallDomainList"]
        if found["Status"] not in ("IMPORTING", "UPDATING"):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"domain list still {found['Status']!r} after 120s")
        time.sleep(2)


def _stored(r53r, list_id: str) -> set[str]:
    names: set[str] = set()
    for page in r53r.get_paginator("list_firewall_domains").paginate(FirewallDomainListId=list_id):
        names.update(page["Domains"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportFirewallDomains into an AutoAllowlist rule's managed list is refused and leaves it
    empty, while the same S3 file imports into a customer list.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_ImportFirewallDomains.html
    """
    s3 = ctx.client("s3")
    r53r = ctx.client("route53resolver")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    token = ctx.unique_name("i").lower()[-12:]

    bucket = ctx.unique_name("sim2real-aalimp-").lower().replace("_", "-")[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    domain = f"seeded-{token}.example.org"
    s3.put_object(Bucket=bucket, Key="domains.txt", Body=f"{domain}\n".encode())
    ctx.on_cleanup(
        _gone_ok(lambda: s3.delete_object(Bucket=bucket, Key="domains.txt"), "NoSuchBucket")
    )
    url = f"s3://{bucket}/domains.txt"

    group_id = r53r.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-aalimp-grp-req-"),
        Name=ctx.unique_name("sim2real-aalimp-grp-")[:64],
        Tags=tag,
    )["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(lambda: _drop_group(r53r, group_id))

    own_id = r53r.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-aalimp-own-req-"),
        Name=ctx.unique_name("sim2real-aalimp-own-")[:64],
        Tags=tag,
    )["FirewallDomainList"]["Id"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: r53r.delete_firewall_domain_list(FirewallDomainListId=own_id),
            "ResourceNotFoundException",
        )
    )

    rule = r53r.create_firewall_rule(
        CreatorRequestId=ctx.unique_name("sim2real-aalimp-rule-req-"),
        FirewallRuleGroupId=group_id,
        Priority=300,
        Action="ALLOW",
        Name=ctx.unique_name("sim2real-aalimp-rule-")[:64],
        FirewallRuleType={"AutoAllowlist": {"InitialDataTimeframeHours": 3}},
    )["FirewallRule"]
    threat_id = rule.get("FirewallThreatProtectionId")
    managed_id = rule.get("FirewallRuleType", {}).get("AutoAllowlist", {}).get(
        "AutoAllowlistFirewallDomainListId"
    )
    assert isinstance(threat_id, str) and re.fullmatch(r"rslvr-ftp-[0-9a-f]{16}", threat_id), (
        f"the created AutoAllowlist rule carries FirewallThreatProtectionId {threat_id!r}"
    )
    assert isinstance(managed_id, str) and re.fullmatch(r"rslvr-fdl-[0-9a-f]+", managed_id), (
        f"the created AutoAllowlist rule carries AutoAllowlistFirewallDomainListId {managed_id!r}"
    )
    ctx.on_cleanup(lambda: _drop_rule(r53r, group_id, threat_id, managed_id))
    _settled(r53r, managed_id)

    code, message = _refused(
        lambda: r53r.import_firewall_domains(
            FirewallDomainListId=managed_id, Operation="REPLACE", DomainFileUrl=url
        )
    )
    assert code == "ValidationException", f"import into the managed list answered {code!r}: {message!r}"
    assert message == "ImportFirewallDomains is not supported for AutoAllowlist domain lists.", (
        f"import refusal message was {message!r}"
    )

    left = _settled(r53r, managed_id)
    assert left["Status"] == "COMPLETE", f"managed list ended {left['Status']!r} after the refusal"
    held = _stored(r53r, managed_id)
    assert held == set(), f"the refused import still put {sorted(held)!r} in the managed list"

    r53r.import_firewall_domains(FirewallDomainListId=own_id, Operation="REPLACE", DomainFileUrl=url)
    own = _settled(r53r, own_id)
    assert own["Status"] == "COMPLETE", (
        f"the same file into a customer list ended {own['Status']!r}: {own.get('StatusMessage')!r}"
    )
    imported = _stored(r53r, own_id)
    assert imported == {domain + "."}, f"the customer list holds {sorted(imported)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
