"""test-dns-answer-serves-a-traffic-policy-instance-record."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "test-dns-answer-serves-a-traffic-policy-instance-record"
GROUP = 'traffic-policies'
SERVICES = ['route53']


# Teardown deletes alias record sets first (a same-zone alias blocks its target's deletion) and
# raises on failure: DeleteHostedZone fails with HostedZoneNotEmpty while any non-NS/SOA record
# set remains. Zone names use `.test`, an RFC 2606 reserved TLD.

def _caller_reference():
    return f"cr-{uuid.uuid4()}"


def _zone_name(ctx, prefix="zone"):
    raw = ctx.unique_name("sim2real-behav-" + prefix).lower().replace("_", "-")
    return f"{raw}.example.test."


def _poll(probe, done, *, timeout_s=60.0, interval_s=2.0, what="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"timed out after {timeout_s}s waiting for {what}; last={last!r}"
            )
        time.sleep(interval_s)


def _change(r53, zone_id, changes, tries=4):
    """Submit a ChangeBatch, retrying only the two documented transient conditions."""
    for attempt in range(tries):
        try:
            resp = r53.change_resource_record_sets(
                HostedZoneId=zone_id, ChangeBatch={"Changes": changes}
            )
            return resp["ChangeInfo"]["Id"]
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code not in ("PriorRequestNotComplete", "Throttling") or attempt == tries - 1:
                raise
            time.sleep(2.0 * (attempt + 1))


def _list_all(r53, zone_id, **extra):
    out = []
    kwargs = {"HostedZoneId": zone_id}
    kwargs.update(extra)
    while True:
        resp = r53.list_resource_record_sets(**kwargs)
        out.extend(resp["ResourceRecordSets"])
        if not resp.get("IsTruncated"):
            return out
        kwargs["StartRecordName"] = resp["NextRecordName"]
        kwargs["StartRecordType"] = resp["NextRecordType"]
        if resp.get("NextRecordIdentifier"):
            kwargs["StartRecordIdentifier"] = resp["NextRecordIdentifier"]


def _at(rrsets, name, rtype):
    return [r for r in rrsets if r["Name"] == name and r["Type"] == rtype]


def _named(rrsets, name):
    return [r for r in rrsets if r["Name"] == name]


def _rrset(name, rtype, values, ttl=300, **extra):
    out = {"Name": name, "Type": rtype, "TTL": ttl,
           "ResourceRecords": [{"Value": v} for v in values]}
    out.update(extra)
    return out


def _create(rrs):
    return {"Action": "CREATE", "ResourceRecordSet": rrs}


def _probe_zone_gone(r53, zone_id):
    try:
        r53.get_hosted_zone(Id=zone_id)
        return False
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code") == "NoSuchHostedZone"


def _empty_and_delete_zone(r53, zone_id):
    def _non_apex():
        return [r for r in _list_all(r53, zone_id) if r["Type"] not in ("NS", "SOA")]

    leftovers = _non_apex()
    leftovers.sort(key=lambda r: 0 if r.get("AliasTarget") else 1)
    for rrs in leftovers:
        try:
            _change(r53, zone_id, [{"Action": "DELETE", "ResourceRecordSet": rrs}])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidChangeBatch" or (
                "not found" not in str(exc)
            ):
                raise
    try:
        _poll(
            _non_apex, lambda rem: rem == [],
            timeout_s=45.0, interval_s=2.0,
            what=f"the non-apex record sets in {zone_id} to clear before DeleteHostedZone",
        )
    except AssertionError:
        raise
    r53.delete_hosted_zone(Id=zone_id)
    _poll(
        lambda: _probe_zone_gone(r53, zone_id), lambda gone: gone,
        timeout_s=45.0, interval_s=2.0,
        what=f"GetHostedZone({zone_id}) to report NoSuchHostedZone after DeleteHostedZone",
    )


def _register_zone(ctx, r53, resp):
    zone_id = resp["HostedZone"]["Id"]
    ctx.on_cleanup(lambda z=zone_id: _empty_and_delete_zone(r53, z))
    return zone_id


def _create_zone(ctx, r53, name=None, **kwargs):
    """Create one hosted zone (public unless a VPC is passed) and register its emptying teardown."""
    resp = r53.create_hosted_zone(
        Name=name or _zone_name(ctx), CallerReference=_caller_reference(), **kwargs
    )
    zone_id = _register_zone(ctx, r53, resp)
    return zone_id, resp["HostedZone"]["Name"]


def _probe_instance_gone(r53, instance_id):
    try:
        r53.get_traffic_policy_instance(Id=instance_id)
        return False
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code") == "NoSuchTrafficPolicyInstance"


def _delete_policy_instance(r53, instance_id, zone_id, name, timeout_s=50.0, interval_s=3.0):
    """Delete the instance, then wait until it and the record it created are gone.

    DeleteTrafficPolicyInstance is asynchronous: until it finishes, DeleteTrafficPolicy fails with
    TrafficPolicyInUse and the instance's record set cannot be deleted directly.
    """
    try:
        r53.delete_traffic_policy_instance(Id=instance_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchTrafficPolicyInstance":
            raise
    _poll(
        lambda: (_probe_instance_gone(r53, instance_id), _named(_list_all(r53, zone_id), name)),
        lambda last: last[0] and last[1] == [],
        timeout_s=timeout_s, interval_s=interval_s,
        what=f"instance {instance_id} and its record set {name} to be gone",
    )


def _delete_policy(r53, policy_id):
    try:
        r53.delete_traffic_policy(Id=policy_id, Version=1)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchTrafficPolicy":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The record a traffic policy instance creates answers DNS with the policy's endpoint value,
    the same way a plain record in the zone does.
    """
    r53 = ctx.client("route53")
    zone_id, zone_name = _create_zone(ctx, r53)
    short_id = zone_id.split("/")[-1]
    doc = {"AWSPolicyFormatVersion": "2015-10-01", "RecordType": "A",
           "Endpoints": {"e1": {"Type": "value", "Value": "203.0.113.30"}},
           "StartEndpoint": "e1"}
    policy_id = r53.create_traffic_policy(
        Name=ctx.unique_name("sim2real-behav-tp-"), Document=json.dumps(doc)
    )["TrafficPolicy"]["Id"]
    ctx.on_cleanup(lambda: _delete_policy(r53, policy_id))

    plain, policy_name = f"plain.{zone_name}", f"tp.{zone_name}"
    _change(r53, zone_id, [_create(_rrset(plain, "A", ["203.0.113.31"], ttl=60))])
    instance_id = r53.create_traffic_policy_instance(
        HostedZoneId=short_id, Name=policy_name, TTL=60, TrafficPolicyId=policy_id,
        TrafficPolicyVersion=1,
    )["TrafficPolicyInstance"]["Id"]
    ctx.on_cleanup(lambda: _delete_policy_instance(r53, instance_id, zone_id, policy_name))
    state = _poll(
        lambda: r53.get_traffic_policy_instance(Id=instance_id)["TrafficPolicyInstance"]["State"],
        lambda s: s in ("Applied", "Failed"), timeout_s=120.0, what="the instance to apply")
    assert state == "Applied", f"traffic policy instance ended {state!r}"
    listed = _at(_list_all(r53, zone_id), policy_name, "A")
    assert [r.get("TrafficPolicyInstanceId") for r in listed] == [instance_id], listed

    def ask(name):
        return r53.test_dns_answer(HostedZoneId=short_id, RecordName=name, RecordType="A")

    assert ask(plain)["RecordData"] == ["203.0.113.31"], "control: the plain record must answer"
    answer = ask(policy_name)
    assert answer["ResponseCode"] == "NOERROR", answer
    assert answer["RecordData"] == ["203.0.113.30"], (
        f"the policy record must answer with the policy endpoint value 203.0.113.30: {answer!r}"
    )

    # Delete the instance here, bounded by the check's own remaining budget rather than the
    # cleanup chain's: that leaves teardown only the already-empty zone and the policy to remove.
    _delete_policy_instance(
        r53, instance_id, zone_id, policy_name,
        timeout_s=min(90.0, ctx.time_left() or 90.0),
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
