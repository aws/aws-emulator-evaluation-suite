"""test-dns-answer-ns-record-delegation-boundary."""
from __future__ import annotations

import time
import uuid

from behavioral_harness import tags

CHECK = "test-dns-answer-ns-record-delegation-boundary"
GROUP = "resource-record-sets"
SERVICES = ["route53"]


def _caller_reference():
    return f"cr-{uuid.uuid4()}"


def _zone_name(ctx):
    raw = ctx.unique_name("sim2real-behav-zone").lower().replace("_", "-")
    # example.com/.org/.net are reserved by AWS for public zones; use a non-reserved suffix.
    return f"{raw}.sim2real-probe-zone.com."


def _poll_insync(r53, change_id, timeout_s=90.0, interval_s=2.0):
    deadline = time.monotonic() + timeout_s
    while True:
        resp = r53.get_change(Id=change_id)
        if resp["ChangeInfo"]["Status"] == "INSYNC":
            return resp
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"timed out after {timeout_s}s waiting for INSYNC; last status={resp['ChangeInfo']['Status']}"
            )
        time.sleep(interval_s)


def _list_all_record_sets(r53, zone_id):
    out = []
    kwargs = {"HostedZoneId": zone_id}
    while True:
        resp = r53.list_resource_record_sets(**kwargs)
        out.extend(resp["ResourceRecordSets"])
        if not resp.get("IsTruncated"):
            return out
        kwargs["StartRecordName"] = resp["NextRecordName"]
        kwargs["StartRecordType"] = resp["NextRecordType"]
        if resp.get("NextRecordIdentifier"):
            kwargs["StartRecordIdentifier"] = resp["NextRecordIdentifier"]


def _empty_and_delete_zone(r53, zone_id, apex_name):
    for rrs in _list_all_record_sets(r53, zone_id):
        if rrs["Name"] == apex_name and rrs["Type"] in ("NS", "SOA"):
            continue
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rrs}]},
        )
    r53.delete_hosted_zone(Id=zone_id)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """TestDNSAnswer for a delegated subdomain's own NS record set answers NOERROR with no
    RecordData, while the same query at the zone apex answers NOERROR with the zone's own
    delegation-set name servers.
    """
    r53 = ctx.client("route53")
    zone_resp = r53.create_hosted_zone(
        Name=_zone_name(ctx),
        CallerReference=_caller_reference(),
        HostedZoneConfig={"Comment": "behavioral-check", "PrivateZone": False},
    )
    zone_id = zone_resp["HostedZone"]["Id"]
    zone_name = zone_resp["HostedZone"]["Name"]
    name_servers = zone_resp["DelegationSet"]["NameServers"]
    ctx.on_cleanup(lambda z=zone_id, n=zone_name: _empty_and_delete_zone(r53, z, n))
    _poll_insync(r53, zone_resp["ChangeInfo"]["Id"])

    sub_name = f"sub.{zone_name}"
    change = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [{
                "Action": "CREATE",
                "ResourceRecordSet": {
                    "Name": sub_name,
                    "Type": "NS",
                    "TTL": 172800,
                    "ResourceRecords": [{"Value": n} for n in name_servers],
                },
            }]
        },
    )
    _poll_insync(r53, change["ChangeInfo"]["Id"])

    # the subdomain's own NS record set is stored with the delegation-set name servers ...
    stored = [
        r for r in _list_all_record_sets(r53, zone_id)
        if r["Name"] == sub_name and r["Type"] == "NS"
    ]
    assert len(stored) == 1, f"expected exactly one NS record set at {sub_name}, got {stored}"
    assert sorted(r["Value"] for r in stored[0]["ResourceRecords"]) == sorted(name_servers), (
        f"expected the stored NS record set to carry the delegation-set name servers, got {stored[0]}"
    )

    # ... but a TestDNSAnswer query at the delegation boundary itself carries no RecordData.
    sub_answer = r53.test_dns_answer(HostedZoneId=zone_id, RecordName=sub_name, RecordType="NS")
    assert sub_answer["ResponseCode"] == "NOERROR", (
        f"expected NOERROR for the subdomain NS query, got {sub_answer['ResponseCode']}: {sub_answer}"
    )
    assert sub_answer["RecordData"] == [], (
        f"expected no RecordData at the delegation boundary {sub_name}, got {sub_answer['RecordData']}"
    )
    assert sub_answer["RecordType"] == "NS", f"RecordType must be echoed: {sub_answer}"
    assert sub_answer["RecordName"] == sub_name, (
        f"RecordName must echo the queried name: {sub_answer}"
    )

    # the zone apex, same record type, answers NOERROR with the zone's own name servers.
    apex_answer = r53.test_dns_answer(HostedZoneId=zone_id, RecordName=zone_name, RecordType="NS")
    assert apex_answer["ResponseCode"] == "NOERROR", (
        f"expected NOERROR for the apex NS query, got {apex_answer['ResponseCode']}: {apex_answer}"
    )
    # The exact strings the zone stores in its apex NS record set, read independently.
    apex_sets = [
        r for r in _list_all_record_sets(r53, zone_id)
        if r["Name"] == zone_name and r["Type"] == "NS"
    ]
    assert len(apex_sets) == 1, f"expected exactly one apex NS record set, got {apex_sets}"
    expected_name_servers = sorted(r["Value"] for r in apex_sets[0]["ResourceRecords"])
    assert sorted(n.rstrip(".") for n in expected_name_servers) == sorted(
        n.rstrip(".") for n in name_servers
    ), f"the apex NS record set {expected_name_servers} is not the delegation set {name_servers}"
    assert sorted(apex_answer["RecordData"]) == expected_name_servers, (
        f"expected the apex NS answer to carry the zone's name servers {expected_name_servers}, "
        f"got {apex_answer['RecordData']}"
    )
    assert apex_answer["RecordType"] == "NS", f"RecordType must be echoed: {apex_answer}"
    assert apex_answer["RecordName"] == zone_name, (
        f"RecordName must echo the queried name: {apex_answer}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
