"""ec2mr-inv2-authorize-ingress-rejects-a-duplicate-ssh-rule-and-leaves-the-rule-count-unchanged."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv2-authorize-ingress-rejects-a-duplicate-ssh-rule-and-leaves-the-rule-count-unchanged"
GROUP = "ssh-reachability"
SERVICES = ["ec2"]

_CIDR = "198.51.100.0/24"
_SSH = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": _CIDR}]}
_SSH_FILTERS = [{"Name": "ip-permission.from-port", "Values": ["22"]},
                {"Name": "ip-permission.to-port", "Values": ["22"]},
                {"Name": "ip-permission.cidr", "Values": [_CIDR]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One AuthorizeSecurityGroupIngress call bundling a duplicate tcp/22 rule with a brand-new
    tcp/2222 rule is refused as a whole: the duplicate's rejection does not let the new rule
    through as a side effect, and the audit filter still finds the group exactly once.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html
    """
    e = ctx.client("ec2")
    stem = ctx.unique_name("sim2real-mri2-dup-")
    new_rule = {"IpProtocol": "tcp", "FromPort": 2222, "ToPort": 2222, "IpRanges": [{"CidrIp": _CIDR}]}

    gid = _sg(ctx, e, stem + "-open22", (_SSH,))
    # Other checks seed the same rule in the region, so the audit filter is scoped to this group.
    own_ssh_filters = _SSH_FILTERS + [{"Name": "group-id", "Values": [gid]}]

    # Positive control FIRST: the group holds the one rule and the audit filter finds it once.
    before = _poll_until(
        lambda: e.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"],
        lambda p: len(p) == 1,
        timeout_s=90.0, interval_s=2.0,
        description=f"group {gid} reports its one SSH rule",
    )
    assert [r["CidrIp"] for r in before[0]["IpRanges"]] == [_CIDR], (
        f"the seeded rule reports IpRanges {before[0].get('IpRanges')!r}"
    )
    assert [g["GroupId"] for g in e.describe_security_groups(Filters=own_ssh_filters)["SecurityGroups"]] == [gid], (
        f"positive control: the SSH filter triple should select only {gid!r}"
    )

    # Break exactly one thing: bundle the identical rule with a brand-new one in a SINGLE call.
    got = _error(lambda: e.authorize_security_group_ingress(
        GroupId=gid, IpPermissions=[_SSH, new_rule]))
    expected = ("InvalidPermission.Duplicate",
                f'the specified rule "peer: {_CIDR}, TCP, from port: 22, to port: 22, ALLOW" already exists')
    assert got == expected, (
        f"bundling the duplicate tcp/22 rule with a new tcp/2222 rule in one call must be refused "
        f"{expected!r}, got {got!r}"
    )

    # Effect absent: the call is refused atomically, so the new tcp/2222 rule in the SAME call was
    # not partially applied, and the audit filter still finds the group exactly once.
    after = e.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"]
    assert after == before, (
        f"the refused call changed the rule list from {before!r} to {after!r}"
    )
    assert len(after) == 1, (
        f"the group holds {len(after)} inbound rules after the refused call, expected 1"
    )
    assert [g["GroupId"] for g in e.describe_security_groups(Filters=own_ssh_filters)["SecurityGroups"]] == [gid], (
        f"after the refused call, the SSH filter triple should still select only {gid!r}"
    )

    # Positive control AFTER: the SAME tcp/2222 rule, submitted on its own rather than bundled with
    # the duplicate, is accepted — the group did not become unwritable.
    e.authorize_security_group_ingress(GroupId=gid, IpPermissions=[new_rule])
    grown = e.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"]
    assert len(grown) == 2, (
        f"the tcp/2222 rule, submitted alone, should bring the group to two rules; it reports "
        f"{len(grown)}: {grown!r}"
    )
    assert sorted(p["FromPort"] for p in grown) == [22, 2222], (
        f"the group's inbound ports read {sorted(p.get('FromPort') for p in grown)!r}"
    )


# ===== helpers =====
def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; raises when the call SUCCEEDS instead.

    An emulator accepting input real AWS rejects is the strongest signal there is; a falsy
    sentinel would turn it into something that reads like a naming difference.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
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


def _sg(ctx, e, name: str, perms=()):
    """A security group in the shared network, with teardown registered before any ingress.

    Registered before the authorize so that a failing assertion between the two still deletes it.
    """
    gid = e.create_security_group(
        GroupName=name, Description=f"sim2real scenario probe {name}",
        VpcId=ctx.network(e.meta.region_name).vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real-probe", "Value": name}]}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: e.delete_security_group(GroupId=gid), "InvalidGroup.NotFound"))
    if perms:
        e.authorize_security_group_ingress(GroupId=gid, IpPermissions=list(perms))
    return gid


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only the resource's own not-found
    codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
