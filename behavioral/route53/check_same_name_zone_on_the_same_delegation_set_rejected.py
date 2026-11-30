"""same-name-zone-on-the-same-delegation-set-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "same-name-zone-on-the-same-delegation-set-rejected"
GROUP = 'hosted-zones'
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


def expect_error(fn, code, message):
    """Require fn to raise ClientError with exactly this (code, message); never swallows success."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        got = (err.get("Code"), err.get("Message") or "")
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected ({code!r}, {message!r}) but the call succeeded: {result!r}")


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


def _delete_delegation_set(r53, ds_id):
    try:
        r53.delete_reusable_delegation_set(Id=ds_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchDelegationSet":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two public zones of one name must not share name servers: a same-name zone without the
    reusable set is accepted, a same-name zone on the same set is refused with ConflictingDomainExists.
    """
    r53 = ctx.client("route53")
    ds_id = r53.create_reusable_delegation_set(
        CallerReference=_caller_reference())["DelegationSet"]["Id"]
    ctx.on_cleanup(lambda: _delete_delegation_set(r53, ds_id))
    name = _zone_name(ctx, "dup")
    first_id, _ = _create_zone(ctx, r53, name, DelegationSetId=ds_id)
    second_id, _ = _create_zone(ctx, r53, name)  # control: its own name servers
    assert second_id != first_id

    def again():
        resp = r53.create_hosted_zone(Name=name, CallerReference=_caller_reference(),
                                      DelegationSetId=ds_id)
        _register_zone(ctx, r53, resp)
        return resp

    _CONFLICTING_DOMAIN = (
        "ConflictingDomainExists",
        f"Cannot create hosted zone with DelegationSetId DelegationSetId:{ds_id.split('/')[-1]} "
        f"as the DNSName {name} conflicts with existing ones sharing the delegation set",
    )
    expect_error(again, *_CONFLICTING_DOMAIN)
    on_set = [z["Id"] for z in r53.list_hosted_zones(DelegationSetId=ds_id)["HostedZones"]]
    assert first_id in on_set and second_id not in on_set, on_set
    same_name = sorted(z["Id"] for z in r53.list_hosted_zones_by_name(DNSName=name)["HostedZones"]
                       if z["Name"] == name)
    assert same_name == sorted([first_id, second_id]), (
        f"the refused zone must not exist; zones named {name}: {same_name}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
