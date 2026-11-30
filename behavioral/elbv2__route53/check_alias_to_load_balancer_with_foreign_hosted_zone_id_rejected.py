"""alias-to-load-balancer-with-foreign-hosted-zone-id-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "alias-to-load-balancer-with-foreign-hosted-zone-id-rejected"
GROUP = 'cross-service'
SERVICES = ['ec2', 'elbv2', 'route53']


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


def _expect_error(fn, what):
    """Require fn to raise ClientError; return (code, Error.Message). Never swallows success."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message") or ""
    raise AssertionError(f"expected {what} to be rejected, but the call succeeded: {result!r}")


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


def _load_balancer(ctx):
    ec2, elb = ctx.client("ec2"), ctx.client("elbv2")
    vpc = _create_vpc(ctx, "10.65.0.0/16")
    azs = [a["ZoneName"] for a in ec2.describe_availability_zones()["AvailabilityZones"]][:2]
    subnets = []
    for i, az in enumerate(azs):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.65.{i}.0/24",
                                AvailabilityZone=az)["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: ec2.delete_subnet(SubnetId=s))
        subnets.append(sid)
    name = ctx.unique_name("s2r-r53-")[:32]
    lb = elb.create_load_balancer(Name=name, Subnets=subnets,
                                  Scheme="internal", Type="application")["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]

    def _enis():
        return ec2.describe_network_interfaces(Filters=[
            {"Name": "vpc-id", "Values": [vpc]},
            {"Name": "description", "Values": [f"ELB app/{name}/*"]}])["NetworkInterfaces"]

    def _drop():
        elb.delete_load_balancer(LoadBalancerArn=arn)
        elb.get_waiter("load_balancers_deleted").wait(
            LoadBalancerArns=[arn], WaiterConfig={"Delay": 1, "MaxAttempts": 300})
        # The load balancer's ENIs outlive DeleteLoadBalancer by minutes and block DeleteSubnet.
        _poll(_enis, lambda enis: enis == [], timeout_s=300.0, interval_s=10.0,
              what=f"the ENIs of load balancer {name} in {vpc} to be released")

    ctx.on_cleanup(_drop)
    return lb


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An alias to a load balancer must carry that load balancer's CanonicalHostedZoneId: the
    right id is accepted, CloudFront's fixed zone id with the same DNS name is refused.
    """
    r53 = ctx.client("route53")
    lb = _load_balancer(ctx)
    zone_id, zone_name = _create_zone(ctx, r53)

    def alias(name, hz):
        return _create({"Name": name, "Type": "A", "AliasTarget": {
            "HostedZoneId": hz, "DNSName": lb["DNSName"], "EvaluateTargetHealth": False}})

    _change(r53, zone_id, [alias(f"ok.{zone_name}", lb["CanonicalHostedZoneId"])])
    ok = _at(_list_all(r53, zone_id), f"ok.{zone_name}", "A")
    assert len(ok) == 1 and ok[0]["AliasTarget"]["HostedZoneId"] == lb["CanonicalHostedZoneId"], ok

    code, msg = _expect_error(
        lambda: _change(r53, zone_id, [alias(f"bad.{zone_name}", "Z2FDTNDATAQYW2")]),
        "an alias to the load balancer under CloudFront's hosted zone id")
    assert code == "InvalidChangeBatch", f"expected InvalidChangeBatch, got {code}: {msg}"
    assert msg == (
        f"[Tried to create an alias that targets {lb['DNSName'].rstrip('.')}., type A in zone "
        f"Z2FDTNDATAQYW2, but the alias target name does not lie within the target zone]"
    ), f"the refusal must name the alias target and the zone id used, got {msg!r}"
    assert _at(_list_all(r53, zone_id), f"bad.{zone_name}", "A") == []


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
