"""private-zone-same-name-same-vpc-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "private-zone-same-name-same-vpc-rejected"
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


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message") or ""
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


def _expect_error(fn, code, message):
    got_code, got_message = _error(fn)
    assert got_code == code, f"expected {code}, got {got_code}: {got_message!r}"
    assert got_message == message, f"expected message {message!r}, got {got_message!r}"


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


def _create_vpc(ctx, cidr):
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock=cidr)["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: ec2.delete_vpc(VpcId=v))
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    return vpc_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A VPC can be associated with one private zone of a given name: the name on a second VPC is
    accepted, a second same-name zone on the first VPC is refused with ConflictingDomainExists.
    """
    r53 = ctx.client("route53")
    vpc1, vpc2 = _create_vpc(ctx, "10.61.0.0/16"), _create_vpc(ctx, "10.62.0.0/16")
    name = _zone_name(ctx, "phz")
    first_id, _ = _create_zone(ctx, r53, name, VPC={"VPCRegion": ctx.region, "VPCId": vpc1})
    _create_zone(ctx, r53, name, VPC={"VPCRegion": ctx.region, "VPCId": vpc2})  # control

    def again():
        resp = r53.create_hosted_zone(Name=name, CallerReference=_caller_reference(),
                                      VPC={"VPCRegion": ctx.region, "VPCId": vpc1})
        _register_zone(ctx, r53, resp)
        return resp

    first_zone_id = first_id.split("/")[-1]
    _conflicting_domain = ("ConflictingDomainExists", (
        f"The VPC {vpc1} in region {ctx.region} has already been associated with the hosted "
        f"zone {first_zone_id} with the same domain name."
    ))
    _expect_error(again, *_conflicting_domain)
    on_vpc = [s["HostedZoneId"] for s in r53.list_hosted_zones_by_vpc(
        VPCId=vpc1, VPCRegion=ctx.region)["HostedZoneSummaries"]]
    assert on_vpc == [first_id.split("/")[-1]], f"vpc1 must keep exactly one zone: {on_vpc}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
