"""sg-egress-to-unknown-prefix-list-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "sg-egress-to-unknown-prefix-list-rejected"
GROUP = "error-propagation"
SERVICES = ['ec2', 'lambda', 's3']


# ===== helpers =====

_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique, findable resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only the resource's own not-found
    codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The peer of a security-group egress rule is an id EC2 resolves at authorize time: a
    syntactically valid but nonexistent prefix list is refused InvalidPrefixListID.NotFound with
    the exact message and adds no rule, while the identical shape against the real S3 list succeeds.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/managed-prefix-lists.html
    """
    ec2 = ctx.client("ec2")
    pls = ec2.describe_managed_prefix_lists(Filters=[
        {"Name": "prefix-list-name", "Values": [f"com.amazonaws.{ctx.region}.s3"]}])["PrefixLists"]
    assert len(pls) == 1, f"expected one S3 managed prefix list in {ctx.region}, got {pls!r}"
    real_pl = pls[0]["PrefixListId"]

    sg = ec2.create_security_group(
        GroupName=_xname(ctx, "npt-plsg"), VpcId=ctx.network().vpc_id,
        Description="Neptune loader egress carve",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _tags_kv()}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))

    # A syntactically valid but nonexistent prefix-list id. Only the referenced object is wrong.
    unknown_pl = "pl-00000000"
    try:
        ec2.authorize_security_group_egress(GroupId=sg, IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 8182, "ToPort": 8182,
            "PrefixListIds": [{"PrefixListId": unknown_pl}]}])
        raise AssertionError(
            "authorizing egress to an unknown prefix list unexpectedly succeeded; real AWS "
            "rejects it, so there is no error to grade"
        )
    except ClientError as exc:
        err = exc.response["Error"]
    assert err["Code"] == "InvalidPrefixListID.NotFound", (
        f"authorizing egress to a nonexistent prefix list must fail InvalidPrefixListID.NotFound, "
        f"got {err!r} — an emulator that stores the peer as a string accepts a rule that can never "
        f"match anything"
    )
    assert err.get("Message") == f"The prefix list ID '{unknown_pl}' does not exist", (
        f"unexpected message: {err.get('Message')!r}"
    )

    # The effect is absent: no rule for that port survives the rejection.
    rules = ec2.describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [sg]}])["SecurityGroupRules"]
    assert [r for r in rules if r.get("FromPort") == 8182] == [], (
        f"the rejected authorize left a rule on port 8182: {rules!r}"
    )

    # Positive control: the identical shape against the real list is accepted, so the group, the
    # protocol and the port range were never the problem.
    ok = ec2.authorize_security_group_egress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 8182, "ToPort": 8182,
        "PrefixListIds": [{"PrefixListId": real_pl}]}])["SecurityGroupRules"]
    assert len(ok) == 1 and ok[0]["PrefixListId"] == real_pl, (
        f"the control authorize returned {ok!r}, expected one rule peered to {real_pl!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
