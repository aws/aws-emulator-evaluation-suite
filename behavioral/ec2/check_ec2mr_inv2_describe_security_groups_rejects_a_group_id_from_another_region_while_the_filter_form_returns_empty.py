"""ec2mr-inv2-describe-security-groups-rejects-a-group-id-from-another-region-while-the-filter-form-returns-empty."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv2-describe-security-groups-rejects-a-group-id-from-another-region-while-the-filter-form-returns-empty"
GROUP = "ssh-reachability"
SERVICES = ["ec2"]

def _ssh_open(ctx, region: str):
    """An ingress rule admitting only the runner's own egress in `region`, never all (RF-E9)."""
    return ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
              "IpRanges": [{"CidrIp": c} for c in ctx.ingress_cidrs(region)]},)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A security group id from another region errors by GroupIds but answers EMPTY by group-id filter.

    Naming the id as an identifier is a not-found error; naming it as a filter value is a legal query
    matching nothing, so a cross-region leak through the filter form carries no error.
    """
    # region-pinned: the task's own Region owns the resource, and us-west-2 is the scenario Region
    # the lookup is sent to.
    home = "us-east-1"
    away = "us-west-2"
    stem = ctx.unique_name("sim2real-mri2-xr-sg-")
    e_home = ctx.client("ec2", region=home)
    e_away = ctx.client("ec2", region=away)

    gid = _sg(ctx, home, stem + "-open22", _ssh_open(ctx, home))

    # Positive control FIRST, in the owning region, in BOTH addressing forms.
    owned = _poll_until(
        lambda: [g["GroupId"] for g in e_home.describe_security_groups(
            GroupIds=[gid])["SecurityGroups"]],
        lambda got: got == [gid],
        timeout_s=90.0, interval_s=2.0,
        description=f"{gid} is describable in {home}",
    )
    assert owned == [gid], f"control by GroupIds in {home} returned {owned!r}"
    by_filter_home = [g["GroupId"] for g in e_home.describe_security_groups(
        Filters=[{"Name": "group-id", "Values": [gid]}])["SecurityGroups"]]
    assert by_filter_home == [gid], (
        f"control by group-id filter in {home} returned {by_filter_home!r}"
    )

    # Break exactly one thing: the region the client points at.
    code, message = _error(lambda: e_away.describe_security_groups(GroupIds=[gid]))
    assert code == "InvalidGroup.NotFound", (
        f"naming the {home} group {gid!r} in GroupIds through an {away} client raised {code!r}, "
        f"expected InvalidGroup.NotFound"
    )
    expected_message = f"The security group '{gid}' does not exist"
    assert message == expected_message, (
        f"expected message {expected_message!r}, got {message!r}"
    )

    # The filter form of the SAME lookup is legal and matches nothing. This is the half an emulator
    # fails silently.
    stray = [g["GroupId"] for g in e_away.describe_security_groups(
        Filters=[{"Name": "group-id", "Values": [gid]}])["SecurityGroups"]]
    assert stray == [], (
        f"an {away} client returned {stray!r} for a group-id filter naming {gid!r}, which lives in "
        f"{home}; security groups are region-scoped and this leak carries no error"
    )

    # Effect absent along the route the task actually takes: no instance in the away region can be
    # reached through the home region's group id.
    reached = [i["InstanceId"] for r in e_away.describe_instances(Filters=[
        {"Name": "instance.group-id", "Values": [gid]}])["Reservations"] for i in r["Instances"]]
    assert reached == [], (
        f"an {away} client returned instances {reached!r} for instance.group-id={gid!r}, a {home} group"
    )

    # Positive control AFTER: the owning region is unaffected by the rejection.
    still = [g["GroupId"] for g in e_home.describe_security_groups(
        GroupIds=[gid])["SecurityGroups"]]
    assert still == [gid], (
        f"{gid!r} is no longer describable in {home} after the {away} rejection: {still!r}"
    )

# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator accepting input
    real AWS rejects is the strongest signal there is, and a sentinel would turn it into something
    that reads like a naming difference.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")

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
