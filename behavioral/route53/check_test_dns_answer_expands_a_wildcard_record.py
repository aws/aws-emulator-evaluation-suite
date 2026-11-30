"""test-dns-answer-expands-a-wildcard-record."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "test-dns-answer-expands-a-wildcard-record"
GROUP = 'data-plane'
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A wildcard record *.<zone> answers a query for any name below the zone that has no
    record of its own, while an explicit record still wins at its own name.
    """
    r53 = ctx.client("route53")
    zone_id, zone_name = _create_zone(ctx, r53)
    short_id = zone_id.split("/")[-1]
    explicit = f"www.{zone_name}"
    _change(r53, zone_id, [
        _create(_rrset(f"*.{zone_name}", "A", ["203.0.113.9"], ttl=60)),
        _create(_rrset(explicit, "A", ["203.0.113.1"], ttl=60)),
    ])

    def ask(name):
        return r53.test_dns_answer(HostedZoneId=short_id, RecordName=name, RecordType="A")

    # Control: the explicit record is served, so the zone is answering at all.
    control = _poll(lambda: ask(explicit), lambda a: a["RecordData"] == ["203.0.113.1"],
                    timeout_s=60.0, what=f"{explicit} to answer 203.0.113.1")
    assert control["ResponseCode"] == "NOERROR", control

    for name in (f"anything.{zone_name}", f"deep.below.{zone_name}"):
        answer = _poll(lambda n=name: ask(n), lambda a: a["RecordData"] == ["203.0.113.9"],
                       timeout_s=60.0, what=f"{name} to answer from the wildcard *.{zone_name}")
        assert answer["ResponseCode"] == "NOERROR", (
            f"{name} is covered by the wildcard *.{zone_name} and must not be NXDOMAIN: {answer!r}"
        )
    final = _poll(lambda: ask(explicit), lambda a: a["RecordData"] == ["203.0.113.1"],
                  timeout_s=60.0, what=f"{explicit} to still answer 203.0.113.1 after the wildcard queries")
    assert final["ResponseCode"] == "NOERROR", final


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
