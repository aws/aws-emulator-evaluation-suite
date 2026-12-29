"""private-zone-occlusion-guardrail-rejects-a-record-under-its-delegation-until-turned-off."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "private-zone-occlusion-guardrail-rejects-a-record-under-its-delegation-until-turned-off"
GROUP = "change-guardrails"
SERVICES = ["route53"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wipe(r53, zone_id: str, apex: str) -> None:
    """Delete the record sets the check wrote, then the zone; deletions pass the guardrail."""
    gone = [
        {"Action": "DELETE", "ResourceRecordSet": rrset}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rrset in page["ResourceRecordSets"]
        if not (rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"))
    ]
    if gone:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": gone})
    r53.delete_hosted_zone(Id=zone_id)


def _a(name: str, address: str) -> dict:
    return {"Action": "CREATE", "ResourceRecordSet": {
        "Name": name, "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": address}]}}


def _commit(r53, zone_id: str, changes: list[dict]) -> None:
    sent = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": changes})
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=sent["ChangeInfo"]["Id"], WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _held(r53, zone_id: str) -> dict[tuple[str, str], list[str]]:
    """{(name, type): sorted values} for every record set in the zone."""
    return {
        (rrset["Name"], rrset["Type"]): sorted(v["Value"] for v in rrset.get("ResourceRecords", []))
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rrset in page["ResourceRecordSets"]
    }


def _guardrails(r53, zone_id: str) -> dict[str, str]:
    features = r53.get_hosted_zone(Id=zone_id)["HostedZone"].get("Features", {})
    return {g["Name"]: g["Status"] for g in features.get("ChangeGuardrails", [])}


def _await_status(r53, zone_id: str, name: str, status: str, budget_s: float) -> None:
    """Poll GetHostedZone until guardrail ``name`` reports ``status``."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _guardrails(r53, zone_id)
        if seen.get(name) == status:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{name} never reported {status}; the zone lists {seen!r}")
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the change batch was expected to be refused but was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A private zone created with the occlusion guardrail on refuses a record under its own
    delegation, admits the delegation's glue, and accepts the same record once the guardrail is off.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-pocc").lower()
    apex = f"{label}.example.net."

    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"the new VPC has id {vpc_id!r}"
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    made = r53.create_hosted_zone(
        Name=apex, CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"PrivateZone": True}, VPC={"VPCRegion": ctx.region, "VPCId": vpc_id},
        ChangeGuardrails=[{"Name": "NS_OCCLUSION_CHECK", "Status": "ENABLED"}])
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _wipe(r53, z, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone_id), f"the private zone has id {zone_id!r}"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.rsplit("/", 1)[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 90))
    _await_status(r53, zone_id, "NS_OCCLUSION_CHECK", "ENABLED", budget)

    branch = f"lab.{apex}"
    glue = f"ns1.{branch}"
    _commit(r53, zone_id, [{"Action": "CREATE", "ResourceRecordSet": {
        "Name": branch, "Type": "NS", "TTL": 300,
        "ResourceRecords": [{"Value": glue}, {"Value": f"ns1.{label}.example.org."}]}}])
    delegated = sorted([glue, f"ns1.{label}.example.org."])
    before = _held(r53, zone_id).get((branch, "NS"))
    assert before == delegated, f"right after its CREATE the delegation lists as {before!r}"
    # Glue for a server the delegation names is a record that belongs at it.
    _commit(r53, zone_id, [_a(glue, "10.62.0.53")])

    hidden = f"api.{branch}"
    got = _refusal(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [_a(hidden, "10.62.0.80")]}))
    want = ("InvalidChangeBatch", (
        f"[RRSet with DNS name {hidden}, type A. NS_OCCLUSION_CHECK: The A record '{hidden}' cannot be "
        f"created because it would be occluded by the NS delegation at '{branch}'. Records below an NS "
        "delegation are served by the delegated nameservers, not this hosted zone. Create the records "
        "in the child zone or remove the parent NS in the same batch if safe.]"))
    assert got == want, f"the record under the delegation was answered {got!r}, expected {want!r}"
    zone_now = _held(r53, zone_id)
    assert (hidden, "A") not in zone_now, f"the refused record is listed: {sorted(zone_now)!r}"
    assert zone_now.get((glue, "A")) == ["10.62.0.53"], f"the glue record lists as {zone_now.get((glue, 'A'))!r}"

    r53.update_hosted_zone_features(
        HostedZoneId=zone_id, ChangeGuardrails=[{"Name": "NS_OCCLUSION_CHECK", "Status": "DISABLED"}])
    _await_status(r53, zone_id, "NS_OCCLUSION_CHECK", "DISABLED", budget)
    _commit(r53, zone_id, [_a(hidden, "10.62.0.80")])
    later = _held(r53, zone_id)
    assert later.get((hidden, "A")) == ["10.62.0.80"], (
        f"with the guardrail off the record lists as {later.get((hidden, 'A'))!r}")
    assert later.get((branch, "NS")) == delegated, (
        f"the delegation lists as {later.get((branch, 'NS'))!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
