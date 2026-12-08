"""get-traffic-policy-instance-returns-each-member-the-create-set."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-traffic-policy-instance-returns-each-member-the-create-set"
GROUP = "traffic-policy"
SERVICES = ["route53"]

_ZONE_ID = re.compile(r"^/hostedzone/(Z[A-Z0-9]+)$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_instance(r53, instance_id: str) -> None:
    """Delete the instance and wait until a read reports it gone, so its records are withdrawn."""
    try:
        r53.delete_traffic_policy_instance(Id=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchTrafficPolicyInstance":
            raise
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            r53.get_traffic_policy_instance(Id=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchTrafficPolicyInstance":
                return
            raise
        time.sleep(2)
    raise AssertionError("the traffic policy instance was still readable 45 s after its delete")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTrafficPolicyInstance returns the hosted zone, name, TTL, policy id and version the create
    set, and the record type of the policy the instance applies.
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-tpi-")
    apex = f"{label}.zones.test"

    zone = r53.create_hosted_zone(
        Name=apex, CallerReference=label,
        HostedZoneConfig={"Comment": "sim2real traffic policy zone", "PrivateZone": False},
    )["HostedZone"]
    zone_path = zone["Id"]
    ctx.on_cleanup(_teardown(lambda zp=zone_path: r53.delete_hosted_zone(Id=zp), "NoSuchHostedZone"))
    shaped = _ZONE_ID.match(zone_path)
    assert shaped, f"hosted zone id has an unexpected shape: {zone_path!r}"
    zone_id = shaped.group(1)

    document = {
        "AWSPolicyFormatVersion": "2015-10-01",
        "RecordType": "CNAME",
        "StartEndpoint": "origin",
        "Endpoints": {"origin": {"Type": "value", "Value": f"origin.{apex}"}},
    }
    policy = r53.create_traffic_policy(Name=label, Document=json.dumps(document))["TrafficPolicy"]
    policy_id = policy["Id"]
    ctx.on_cleanup(_teardown(
        lambda pid=policy_id: r53.delete_traffic_policy(Id=pid, Version=1), "NoSuchTrafficPolicy"))
    assert _UUID.match(policy_id), f"traffic policy id has an unexpected shape: {policy_id!r}"
    assert policy["Version"] == 1, f"a new traffic policy started at version {policy['Version']!r}"

    record_name = f"www.{apex}"
    ttl = 137
    created = r53.create_traffic_policy_instance(
        HostedZoneId=zone_id, Name=record_name, TTL=ttl,
        TrafficPolicyId=policy_id, TrafficPolicyVersion=1,
    )["TrafficPolicyInstance"]
    instance_id = created["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _delete_instance(r53, iid))
    assert _UUID.match(instance_id), f"traffic policy instance id has an unexpected shape: {instance_id!r}"

    # The records are written asynchronously; poll to the terminal state.
    deadline = time.monotonic() + 120
    while True:
        got = r53.get_traffic_policy_instance(Id=instance_id)["TrafficPolicyInstance"]
        if got["State"] == "Applied" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got["State"] == "Applied", f"the instance settled in state {got['State']!r}"

    expected = {
        "Id": instance_id,
        "HostedZoneId": zone_id,
        "Name": f"{record_name}.",
        "TTL": ttl,
        "TrafficPolicyId": policy_id,
        "TrafficPolicyVersion": 1,
        "TrafficPolicyType": "CNAME",
    }
    actual = {k: got.get(k) for k in expected}
    assert actual == expected, f"GetTrafficPolicyInstance returned {actual!r}, the create set {expected!r}"

    listed = r53.list_traffic_policy_instances_by_hosted_zone(HostedZoneId=zone_id)["TrafficPolicyInstances"]
    mine = [i for i in listed if i["Id"] == instance_id]
    assert len(mine) == 1, f"the zone's instance listing held the instance {len(mine)} time(s)"
    assert {k: mine[0].get(k) for k in expected} == expected, (
        f"the zone's instance listing returned {mine[0]!r}, the create set {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
