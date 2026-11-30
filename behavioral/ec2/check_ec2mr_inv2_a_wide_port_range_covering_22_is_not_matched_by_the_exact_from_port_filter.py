"""ec2mr-inv2-a-wide-port-range-covering-22-is-not-matched-by-the-exact-from-port-filter."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv2-a-wide-port-range-covering-22-is-not-matched-by-the-exact-from-port-filter"
GROUP = "ssh-reachability"
SERVICES = ["ec2"]

def _ssh_filters(cidr: str) -> list[dict]:
    """The exact-port SSH filter triple for DescribeSecurityGroups."""
    return [{"Name": "ip-permission.from-port", "Values": ["22"]},
            {"Name": "ip-permission.to-port", "Values": ["22"]},
            {"Name": "ip-permission.cidr", "Values": [cidr]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ip-permission.from-port matches a rule's start port, not any port its range covers.

    A tcp/0-65535 rule from the VPC CIDR admits SSH but is invisible to an exact
    from-port=22/to-port=22 filter; a filter naming its own 0/65535 bounds finds it instead.
    """
    region = ctx.region
    e = ctx.client("ec2", region=region)
    stem = ctx.unique_name("sim2real-mri2-w-")
    cidr = ctx.network(region).cidr

    wide = _sg(ctx, region, stem + "-all-tcp", (
        {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "IpRanges": [{"CidrIp": cidr}]},))
    exact = _sg(ctx, region, stem + "-only22", (
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": cidr}]},))

    rules = _poll_until(
        lambda: e.describe_security_groups(GroupIds=[wide])["SecurityGroups"][0]["IpPermissions"],
        lambda p: len(p) == 1,
        timeout_s=90.0, interval_s=2.0,
        description=f"the wide group {wide} reports its one rule",
    )
    perm = rules[0]
    assert perm["FromPort"] == 0 and perm["ToPort"] == 65535, (
        f"the wide group's rule reads FromPort={perm.get('FromPort')!r} "
        f"ToPort={perm.get('ToPort')!r}, expected 0 and 65535"
    )
    assert [r["CidrIp"] for r in perm["IpRanges"]] == [cidr], (
        f"the wide group's rule source reads {perm.get('IpRanges')!r}"
    )
    # The rule genuinely covers 22 — this is what makes the miss below a semantic finding rather than a
    # tautology about an unrelated group.
    assert perm["FromPort"] <= 22 <= perm["ToPort"], (
        f"the wide rule {perm['FromPort']}-{perm['ToPort']} does not cover port 22, so nothing here "
        f"is about SSH"
    )

    matched = {g["GroupId"] for g in e.describe_security_groups(
        Filters=_ssh_filters(cidr))["SecurityGroups"]}
    assert exact in matched, (
        f"positive control: the tcp/22-only group {exact!r} must be matched by the filter triple; "
        f"matched {sorted(matched & {wide, exact})!r}"
    )
    assert wide not in matched, (
        f"the group allowing tcp/0-65535 from {cidr} ({wide!r}) was matched by an "
        f"ip-permission.from-port=22 filter. from-port matches the START of the range, so real AWS "
        f"does not select it — an emulator implementing the filter as port CONTAINMENT diverges here"
    )

    # The wide group IS reachable through the filter that names its actual bounds, which proves the
    # miss above is positional and not the group being invisible.
    by_bounds = {g["GroupId"] for g in e.describe_security_groups(Filters=[
        {"Name": "ip-permission.from-port", "Values": ["0"]},
        {"Name": "ip-permission.to-port", "Values": ["65535"]},
        {"Name": "ip-permission.cidr", "Values": [cidr]}])["SecurityGroups"]}
    assert wide in by_bounds, (
        f"the wide group {wide!r} is not matched by from-port=0/to-port=65535 either, so it is simply "
        f"not being filtered on; matched {sorted(by_bounds & {wide, exact})!r}"
    )
    assert exact not in by_bounds, (
        f"the tcp/22-only group {exact!r} was matched by a from-port=0/to-port=65535 filter"
    )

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
    """The on_cleanup slot for a security group: retry DependencyViolation, then raise.

    A group still attached to an ENI fails DeleteSecurityGroup with DependencyViolation,
    hence the bounded retry rather than a single attempt.
    """
    e = ctx.client("ec2", region=region)
    end = time.monotonic() + 300.0
    while True:
        try:
            e.delete_security_group(GroupId=gid)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= end:
                raise
            time.sleep(10)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
