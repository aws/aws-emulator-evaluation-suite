"""ec2mr-inv2-authorize-ingress-rejects-a-cidr-with-an-out-of-range-prefix-length."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-inv2-authorize-ingress-rejects-a-cidr-with-an-out-of-range-prefix-length"
GROUP = "ssh-reachability"
SERVICES = ["ec2"]

# A documentation range: this check's subject is CIDR validation on a NEW rule, not the
# openness of the group's pre-existing one.
_SSH_OPEN = ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
              "IpRanges": [{"CidrIp": "198.51.100.0/24"}]},)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CIDR whose prefix length cannot exist, or whose text is malformed, is refused as
    InvalidParameterValue and never stored; a merely non-canonical CIDR (host bits set) is
    accepted and canonicalised, so the two refusals are about impossibility, not strictness.
    """
    region = ctx.region
    e = ctx.client("ec2", region=region)
    stem = ctx.unique_name("sim2real-mri2-cidr-")

    gid = _sg(ctx, region, stem + "-open22", _SSH_OPEN)

    before = _poll_until(
        lambda: e.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"],
        lambda p: len(p) == 1,
        timeout_s=90.0, interval_s=2.0,
        description=f"group {gid} reports its one SSH rule",
    )

    # Break exactly one thing: a prefix length above 32.
    got = _client_error(lambda: e.authorize_security_group_ingress(
        GroupId=gid, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 99, "ToPort": 99,
                                     "IpRanges": [{"CidrIp": "0.0.0.0/33"}]}]))
    assert got == ("InvalidParameterValue", "CIDR block 0.0.0.0/33 is malformed"), (
        f"authorizing the IPv4 CIDR 0.0.0.0/33 raised {got!r}, expected "
        f"('InvalidParameterValue', 'CIDR block 0.0.0.0/33 is malformed') — 32 is the largest "
        f"IPv4 prefix length"
    )

    # A structurally malformed CIDR: same code, different defect.
    got2 = _client_error(lambda: e.authorize_security_group_ingress(
        GroupId=gid, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 98, "ToPort": 98,
                                     "IpRanges": [{"CidrIp": "0.0.0.0/0/0"}]}]))
    assert got2 == ("InvalidParameterValue", "CIDR block 0.0.0.0/0/0 is malformed"), (
        f"authorizing the malformed CIDR 0.0.0.0/0/0 raised {got2!r}, expected "
        f"('InvalidParameterValue', 'CIDR block 0.0.0.0/0/0 is malformed')"
    )

    # Effect absent: neither refused rule was stored.
    after = e.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"]
    assert after == before, (
        f"the refused CIDRs changed the rule list from {before!r} to {after!r}"
    )
    ports = sorted(p["FromPort"] for p in after)
    assert ports == [22], (
        f"the group's inbound from-ports read {ports!r}; the refused rules used 98 and 99"
    )

    # The boundary: a NON-CANONICAL but well-formed CIDR is accepted and canonicalised, so the two
    # rejections above are about impossibility rather than about strictness.
    e.authorize_security_group_ingress(GroupId=gid, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 97, "ToPort": 97,
         "IpRanges": [{"CidrIp": "10.1.2.3/8"}]}])
    grown = e.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"]
    lenient = [r["CidrIp"] for p in grown if p["FromPort"] == 97 for r in p["IpRanges"]]
    assert lenient == ["10.0.0.0/8"], (
        f"10.1.2.3/8 must be accepted and stored as 10.0.0.0/8; the tcp/97 rule reports {lenient!r}"
    )

def _client_error(fn) -> tuple[str, str]:
    """The (code, message) AWS returns for fn().

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")

def _poll_until(probe, predicate, *, timeout_s, interval_s=4.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _sg(ctx, region: str, name: str, perms=()):
    """A security group in `region`'s ctx.network() VPC, teardown registered before any ingress.

    Registered before the authorize so that a failing assertion between the two still deletes it.
    """
    e = ctx.client("ec2", region=region)
    gid = e.create_security_group(
        GroupName=name, Description=f"sim2real scenario probe {name}",
        VpcId=ctx.network(region).vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real-probe", "Value": name}]}])["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_net(ctx, region, gid))
    if perms:
        e.authorize_security_group_ingress(GroupId=gid, IpPermissions=list(perms))
    return gid

def _delete_sg_net(ctx, region: str, gid: str) -> None:
    """The on_cleanup slot for a security group: not-found means already gone, anything else raises.

    A bounded retry absorbs DependencyViolation alone, since AWS can still be detaching the group
    from a default network interface when teardown runs; every other failure propagates.
    """
    from botocore.exceptions import ClientError

    e = ctx.client("ec2", region=region)
    end = time.monotonic() + 300.0
    while True:
        try:
            e.delete_security_group(GroupId=gid)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code == "DependencyViolation" and time.monotonic() < end:
                time.sleep(10)
                continue
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
