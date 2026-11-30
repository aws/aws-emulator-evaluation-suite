"""ec2mr-inv2-ssh-open-group-filter-selects-only-the-group-open-to-the-internet."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv2-ssh-open-group-filter-selects-only-the-group-open-to-the-internet"
GROUP = "ssh-reachability"
SERVICES = ["ec2"]

_SSH_OPEN = ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
              # open-ingress-subject: the positive control for the three-filter SSH-open
              # conjunction must itself be open to the internet on tcp/22, or a match proves nothing.
              "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},)
# The three filters that select a group open on tcp/22 to 0.0.0.0/0.
_SSH_FILTERS = [{"Name": "ip-permission.from-port", "Values": ["22"]},
                {"Name": "ip-permission.to-port", "Values": ["22"]},
                {"Name": "ip-permission.cidr", "Values": ["0.0.0.0/0"]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The three-filter conjunction that defines "SSH-open" selects the open group and none of four
    near misses (narrowed CIDR, wrong port, IPv6-only, no rules), and each filter term carries its
    own weight rather than one term doing all the discriminating.
    """
    region = ctx.region
    e = ctx.client("ec2", region=region)
    stem = ctx.unique_name("sim2real-mri2-f-")

    target = _sg(ctx, region, stem + "-open22", _SSH_OPEN)
    narrow = _sg(ctx, region, stem + "-ssh-narrow", (
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
         "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},))
    wrongport = _sg(ctx, region, stem + "-http80", (
        {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
         # open-ingress-subject: open to 0.0.0.0/0 on the wrong port is the near miss under
         # test — it must fail the filter on the port terms alone, not the cidr term.
         "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},))
    v6 = _sg(ctx, region, stem + "-ssh-v6", (
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
         # open-ingress-subject: an IPv6-open SSH rule is the near miss under test — it must
         # be invisible to a filter naming an IPv4 cidr.
         "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},))
    empty = _sg(ctx, region, stem + "-norules")

    mine = {target, narrow, wrongport, v6, empty}
    assert len(mine) == 5, f"the five groups did not get five distinct ids: {mine!r}"

    # All five must be describable before the discrimination below means anything: otherwise "not
    # matched" is indistinguishable from "not created yet".
    present = _poll_until(
        lambda: {g["GroupId"] for g in e.describe_security_groups(
            GroupIds=sorted(mine))["SecurityGroups"]},
        lambda got: got == mine,
        timeout_s=90.0, interval_s=2.0,
        description="all five probe groups are describable",
    )
    assert present == mine, f"only {sorted(present)!r} of {sorted(mine)!r} are describable"

    matched = {g["GroupId"] for g in e.describe_security_groups(
        Filters=_SSH_FILTERS)["SecurityGroups"]}

    assert target in matched, (
        f"the group open on tcp/22 to 0.0.0.0/0 ({target!r}) was not matched by the from-port + "
        f"to-port + cidr conjunction; matched {sorted(matched)!r}"
    )
    for gid, why in ((narrow, "its SSH rule is scoped to 10.0.0.0/8, not 0.0.0.0/0"),
                     (wrongport, "it opens tcp/80, not tcp/22"),
                     (v6, "its SSH rule is IPv6 (::/0) and the filter names an IPv4 CIDR"),
                     (empty, "it has no inbound rules at all")):
        assert gid not in matched, (
            f"group {gid!r} was matched by the SSH-open conjunction, but {why} — the "
            f"ip-permission.* filters are not discriminating, so every group in the region reads as "
            f"internet-facing"
        )

    # Each filter must carry weight on its own: dropping the CIDR term admits the narrowed group,
    # dropping the port terms admits the wrong-port group. This is what proves the conjunction is a
    # conjunction rather than one filter doing all the work.
    no_cidr = {g["GroupId"] for g in e.describe_security_groups(Filters=[
        {"Name": "ip-permission.from-port", "Values": ["22"]},
        {"Name": "ip-permission.to-port", "Values": ["22"]}])["SecurityGroups"]}
    assert {target, narrow} <= no_cidr, (
        f"without the cidr term both the open and the narrowed SSH group must match; matched "
        f"{sorted(no_cidr & mine)!r}"
    )
    assert wrongport not in no_cidr, (
        f"the tcp/80 group {wrongport!r} matched a from-port/to-port 22 filter"
    )

    no_port = {g["GroupId"] for g in e.describe_security_groups(Filters=[
        {"Name": "ip-permission.cidr", "Values": ["0.0.0.0/0"]}])["SecurityGroups"]}
    assert {target, wrongport} <= no_port, (
        f"without the port terms both the tcp/22 and the tcp/80 group open to 0.0.0.0/0 must match; "
        f"matched {sorted(no_port & mine)!r}"
    )
    assert narrow not in no_port, (
        f"the 10.0.0.0/8-scoped group {narrow!r} matched an ip-permission.cidr=0.0.0.0/0 filter"
    )

# ===== helpers =====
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
        GroupName=name, Description=f"sim2real scenario probe {name}", VpcId=ctx.network(region).vpc_id,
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
