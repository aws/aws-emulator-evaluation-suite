"""ns-occlusion-guardrail-rejects-a-delegation-over-records-unless-the-same-request-removes-them."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ns-occlusion-guardrail-rejects-a-delegation-over-records-unless-the-same-request-removes-them"
GROUP = "resource-record-sets"
SERVICES = ["route53"]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_zone(r53, zone_id, apex):
    """Delete every record but the apex SOA and NS, then the zone; deletions pass the guardrail."""
    doomed = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] == f"{apex}." and rrset["Type"] in ("SOA", "NS"):
                continue
            doomed.append({"Action": "DELETE", "ResourceRecordSet": rrset})
    if doomed:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": doomed})
    r53.delete_hosted_zone(Id=zone_id)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the change to be refused, but it was accepted: {result!r}")


def _rrsets(r53, zone_id):
    """Every ``(name, type)`` in the zone with its sorted values."""
    found = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            found[(rrset["Name"], rrset["Type"])] = sorted(
                r["Value"] for r in rrset.get("ResourceRecords", []))
    return found


def _until(read, ok, what, budget_s=60.0):
    """Poll ``read()`` until ``ok`` holds for it; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {got!r}")
        time.sleep(1.0)


def _a(name, value):
    return {"Name": name, "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": value}]}


def _ns(name, hosts):
    return {"Name": name, "Type": "NS", "TTL": 300, "ResourceRecords": [{"Value": h} for h in hosts]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With the occlusion guardrail on, an NS record for a subdomain that already holds records is
    refused and changes nothing, while one request that deletes those records and creates the NS
    record is accepted.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-occl-").lower().replace("_", "-")
    apex = f"{label}.example.test"
    zone = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("sim2real-occl-ref-"),
        HostedZoneConfig={"Comment": "sim2real occlusion guardrail", "PrivateZone": False},
        ChangeGuardrails=[{"Name": "NS_OCCLUSION_CHECK", "Status": "ENABLED"}])
    zone_id = zone["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: _drop_zone(r53, zone_id, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/Z[0-9A-Z]{1,31}", zone["HostedZone"]["Id"]), (
        f"CreateHostedZone must return an Id of the form /hostedzone/Z..., got {zone['HostedZone']['Id']!r}")
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id,
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    guardrails = {g["Name"]: g["Status"] for g in
                  r53.get_hosted_zone(Id=zone_id)["HostedZone"]["Features"]["ChangeGuardrails"]}
    assert guardrails.get("NS_OCCLUSION_CHECK") == "ENABLED", (
        f"the zone was created with NS_OCCLUSION_CHECK enabled; GetHostedZone lists {guardrails!r}")

    branch = f"branch.{apex}"
    hidden = f"app.{branch}"
    spare = f"spare.{apex}"
    hosts = [f"ns1.{label}.example.net", f"ns2.{label}.example.net"]
    r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "CREATE", "ResourceRecordSet": _a(hidden, "192.0.2.10")}]})

    # The legal neighbour: a delegation of a subdomain that holds no records is accepted.
    r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "CREATE", "ResourceRecordSet": _ns(spare, hosts)}]})
    _until(lambda: _rrsets(r53, zone_id), lambda s: (f"{spare}.", "NS") in s,
           "the NS record for a subdomain without records")

    code, message = _refusal(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [
            {"Action": "CREATE", "ResourceRecordSet": _ns(branch, hosts)}]}))
    assert (code, message) == ("InvalidChangeBatch", (
        f"[RRSet with DNS name {branch}., type NS. NS_OCCLUSION_CHECK: The NS record at "
        f"'{branch}.' cannot be created because it would occlude existing record '{hidden}.' (A). "
        "This record would become unreachable as queries would be delegated to the new "
        "nameservers. Verify intended records to keep exist in the delegation target zone and "
        "delete the records in this change batch or opt out once you are sure it is safe.]"
    )),f"the NS record over an existing record was answered {(code, message)!r}"
    after = _rrsets(r53, zone_id)
    assert (f"{branch}.", "NS") not in after, (
        f"the refused NS record must not exist; the zone holds {sorted(after)!r}")
    assert after.get((f"{hidden}.", "A")) == ["192.0.2.10"], (
        f"the record under the subdomain must be unchanged; got {after.get((f'{hidden}.', 'A'))!r}")

    r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "DELETE", "ResourceRecordSet": _a(hidden, "192.0.2.10")},
        {"Action": "CREATE", "ResourceRecordSet": _ns(branch, hosts)}]})
    fixed = _until(lambda: _rrsets(r53, zone_id), lambda s: (f"{branch}.", "NS") in s,
                   "the NS record created in the same request that deletes the records under it")
    assert fixed[(f"{branch}.", "NS")] == sorted(hosts), (
        f"the delegation must carry {sorted(hosts)!r}, got {fixed[(f'{branch}.', 'NS')]!r}")
    assert (f"{hidden}.", "A") not in fixed, (
        f"the record deleted in that request must be gone; the zone holds {sorted(fixed)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
