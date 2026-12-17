"""ns-delegation-over-existing-records-rejected-until-they-are-deleted."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ns-delegation-over-existing-records-rejected-until-they-are-deleted"
GROUP = "change-guardrails"
SERVICES = ["route53"]

_DELEGATE_TO = "ns1.example.net."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_zone(r53, zone_id: str, apex: str) -> None:
    """Delete every record the zone holds besides its apex NS and SOA, then the zone."""
    extra = [
        {"Action": "DELETE", "ResourceRecordSet": rrset}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rrset in page["ResourceRecordSets"]
        if not (rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"))
    ]
    if extra:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": extra})
    r53.delete_hosted_zone(Id=zone_id)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the change was expected to be refused but was accepted: {answer!r}")


def _ns(name: str) -> dict:
    return {"Name": name, "Type": "NS", "TTL": 300, "ResourceRecords": [{"Value": _DELEGATE_TO}]}


def _host(name: str) -> dict:
    return {"Name": name, "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": "192.0.2.44"}]}


def _one(action: str, rrset: dict) -> dict:
    return {"Changes": [{"Action": action, "ResourceRecordSet": rrset}]}


def _sets_named(r53, zone_id: str, name: str, rtype: str) -> list:
    page = r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=name, StartRecordType=rtype, MaxItems="1"
    )
    return [s for s in page["ResourceRecordSets"] if s["Name"] == name and s["Type"] == rtype]


def _guardrail(r53, zone_id: str, name: str):
    rails = r53.get_hosted_zone(Id=zone_id)["HostedZone"]["Features"]["ChangeGuardrails"]
    return {g["Name"]: g["Status"] for g in rails}.get(name)


def _await(read, done, what: str, budget_s: float = 120.0):
    """Repeat ``read()`` until ``done`` holds for its answer; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f} s; last read {answer!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With the occlusion guardrail on, an NS record delegating a subdomain that already holds a
    record is refused and not written; a delegation with nothing below it is accepted, and the
    refused one is accepted once the record below it is deleted.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-occl-').lower()}.example.test."
    branch = f"branch.{apex}"
    leaf = f"app.{branch}"
    empty_branch = f"spare.{apex}"

    made = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(
        _teardown(lambda z=zone_id: _drop_zone(r53, z, apex), "NoSuchHostedZone")
    )
    assert made["HostedZone"]["Name"] == apex, f"zone name {made['HostedZone']['Name']!r}"

    r53.update_hosted_zone_features(
        HostedZoneId=zone_id,
        ChangeGuardrails=[{"Name": "NS_OCCLUSION_CHECK", "Status": "ENABLED"}],
    )
    _await(
        lambda: _guardrail(r53, zone_id, "NS_OCCLUSION_CHECK"),
        lambda status: status == "ENABLED",
        "NS_OCCLUSION_CHECK reported ENABLED",
    )

    r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=_one("CREATE", _host(leaf)))
    assert len(_sets_named(r53, zone_id, leaf, "A")) == 1, f"the A record at {leaf!r} is missing"

    r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch=_one("CREATE", _ns(empty_branch))
    )
    control = _sets_named(r53, zone_id, empty_branch, "NS")
    assert len(control) == 1, f"the delegation with nothing below it was not written: {control!r}"

    code, message = _refusal(
        lambda: r53.change_resource_record_sets(
            HostedZoneId=zone_id, ChangeBatch=_one("CREATE", _ns(branch))
        )
    )
    expected = (
        f"[RRSet with DNS name {branch}, type NS. NS_OCCLUSION_CHECK: The NS record at "
        f"'{branch}' cannot be created because it would occlude existing record '{leaf}' (A). "
        "This record would become unreachable as queries would be delegated to the new "
        "nameservers. Verify intended records to keep exist in the delegation target zone and "
        "delete the records in this change batch or opt out once you are sure it is safe.]"
    )
    assert (code, message) == ("InvalidChangeBatch", expected), (
        f"delegating {branch!r} over an existing record answered {(code, message)!r}"
    )
    refused = _sets_named(r53, zone_id, branch, "NS")
    assert refused == [], f"the refused delegation was written anyway: {refused!r}"
    still = _sets_named(r53, zone_id, leaf, "A")
    assert len(still) == 1, f"the record below the refused delegation changed: {still!r}"

    r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=_one("DELETE", _host(leaf)))
    assert _sets_named(r53, zone_id, leaf, "A") == [], f"the A record at {leaf!r} was not deleted"

    r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=_one("CREATE", _ns(branch)))
    written = _sets_named(r53, zone_id, branch, "NS")
    values = [r["Value"] for s in written for r in s["ResourceRecords"]]
    assert values == [_DELEGATE_TO], f"the delegation after the delete holds {values!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
