"""ec2mr-inv2-authorize-ingress-rejects-an-inverted-port-range."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-inv2-authorize-ingress-rejects-an-inverted-port-range"
GROUP = "ssh-reachability"
SERVICES = ["ec2"]

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule whose ToPort is below its FromPort is refused with the exact message AWS gives, and the
    group's rule set — and what an independent read of it reports — is left exactly as it was.
    """
    region = ctx.region
    e = ctx.client("ec2", region=region)
    stem = ctx.unique_name("sim2real-mri2-rng-")
    cidrs = [{"CidrIp": c} for c in ctx.ingress_cidrs(region)]

    gid = _sg(ctx, region, stem + "-open22", (
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": cidrs},))

    before = _poll_until(
        lambda: e.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"],
        lambda p: len(p) == 1,
        timeout_s=90.0, interval_s=2.0,
        description=f"group {gid} reports its one SSH rule",
    )
    assert before[0]["FromPort"] <= before[0]["ToPort"], (
        f"the seeded control rule is itself inverted: {before[0]!r}"
    )

    # Break exactly one thing: ToPort below FromPort.
    narrow_from, narrow_to = 22, 21
    err = _client_error(lambda: e.authorize_security_group_ingress(
        GroupId=gid, IpPermissions=[{"IpProtocol": "tcp", "FromPort": narrow_from,
                                     "ToPort": narrow_to, "IpRanges": cidrs}]))
    got = (err.get("Code"), err.get("Message"))
    expected = ("InvalidParameterValue", f"Invalid TCP/UDP port range({narrow_from}:{narrow_to})")
    assert got == expected, (
        f"authorizing tcp/{narrow_from}-{narrow_to} (an inverted range) raised {got!r}, expected "
        f"{expected!r}"
    )

    # A wider inversion, so the rejection is about the ordering and not about that one pair.
    wide_from, wide_to = 443, 80
    err2 = _client_error(lambda: e.authorize_security_group_ingress(
        GroupId=gid, IpPermissions=[{"IpProtocol": "tcp", "FromPort": wide_from,
                                     "ToPort": wide_to, "IpRanges": cidrs}]))
    got2 = (err2.get("Code"), err2.get("Message"))
    expected2 = ("InvalidParameterValue", f"Invalid TCP/UDP port range({wide_from}:{wide_to})")
    assert got2 == expected2, (
        f"authorizing tcp/{wide_from}-{wide_to} raised {got2!r}, expected {expected2!r}"
    )

    # Effect absent: nothing was stored, in either direction.
    after = e.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"]
    assert after == before, (
        f"the refused inverted ranges changed the rule list from {before!r} to {after!r}"
    )
    for p in after:
        assert p["FromPort"] <= p["ToPort"], (
            f"the group holds a rule whose range is inverted: {p!r}"
        )
    assert sorted(p["FromPort"] for p in after) == [22], (
        f"the group's inbound from-ports read {sorted(p.get('FromPort') for p in after)!r}, expected "
        f"only 22"
    )

    # Positive control AFTER: a correctly ordered range on the same ports is accepted.
    e.authorize_security_group_ingress(GroupId=gid, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 443, "IpRanges": cidrs}])
    grown = e.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"]
    ranges = sorted((p["FromPort"], p["ToPort"]) for p in grown)
    assert ranges == [(22, 22), (80, 443)], (
        f"after the accepted 80-443 rule the group's ranges read {ranges!r}"
    )

# ===== helpers =====
def _client_error(fn) -> dict:
    """The AWS error dict (`Code`, `Message`) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator accepting input
    real AWS rejects is the strongest signal there is, and returning "" would turn it into
    something that reads like a naming difference.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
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
    """A security group in `region`'s shared network, with teardown registered before any ingress.

    Registered before the authorize so that a failing assertion between the two still deletes it.
    """
    e = ctx.client("ec2", region=region)
    gid = e.create_security_group(
        GroupName=name, Description=f"sim2real scenario probe {name}", VpcId=ctx.network(region).vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real-probe", "Value": name}]}])["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_net(ctx, region, gid))
    if perms:
        e.authorize_security_group_ingress(GroupId=gid, IpPermissions=list(perms))
    return gid

def _delete_sg_net(ctx, region: str, gid: str) -> None:
    """The on_cleanup slot for a security group: retry DependencyViolation, then raise.

    terminate_instances returns long before the instance's ENI is released, and a group still attached
    to an ENI fails DeleteSecurityGroup with DependencyViolation. Cleanup is LIFO and the group is
    registered before the instances that use it, so the terminate has already been issued by the time
    this runs — but issued is not finished, hence the bounded retry rather than a single attempt.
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
            if code != "DependencyViolation" or time.monotonic() >= end:
                raise
            time.sleep(10)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
