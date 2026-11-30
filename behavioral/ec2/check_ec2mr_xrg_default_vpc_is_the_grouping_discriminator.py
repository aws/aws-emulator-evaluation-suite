"""ec2mr-xrg-default-vpc-is-the-grouping-discriminator."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-xrg-default-vpc-is-the-grouping-discriminator"
GROUP = 'cross-region-instance-inventory'
SERVICES = ['ec2']


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-xrg"}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A created VPC is classified non-default by the field and by both filter spellings, the
    region holds at most one default VPC and never the probe, and deleting the probe leaves the
    default set unchanged while the probe itself becomes both absent and unusable.
    """
    ec2 = ctx.client("ec2")

    created = ec2.create_vpc(CidrBlock="10.82.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]
    vpc = created["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    # A VPC the caller created is never the default. The flag is present, not omitted.
    assert created["IsDefault"] is False, (
        f"a newly created VPC reports IsDefault={created['IsDefault']!r}, expected False"
    )

    # The server-side filter agrees with the field, in both spellings real EC2 accepts. Scoped to
    # the probe by id, so the account's other networks cannot move the answer.
    for spelling in ("is-default", "isDefault"):
        for value, want in (("false", [vpc]), ("true", [])):
            matched = [
                v["VpcId"] for v in ec2.describe_vpcs(
                    Filters=[{"Name": "vpc-id", "Values": [vpc]},
                             {"Name": spelling, "Values": [value]}]
                )["Vpcs"]
            ]
            assert matched == want, (
                f"filter {spelling!r}={value} scoped to the created VPC {vpc!r} matched "
                f"{matched!r}, expected {want!r} — the filter must agree with the IsDefault field, "
                f"and real EC2 serves this spelling"
            )

    # The default side, graded by membership: EC2 holds at most one default VPC per region, each
    # one it lists reports IsDefault true, and the probe is never among them.
    defaults = _defaults(ec2)
    assert len(defaults) <= 1, (
        f"{ctx.region} lists {sorted(defaults)!r} under is-default=true; a region holds at most "
        f"one default VPC"
    )
    assert vpc not in defaults, f"the created VPC {vpc!r} is being reported as the region default"

    # Tearing down the non-default probe must not disturb the default, and the probe itself must
    # become both absent and unusable — the discriminator is live, not a value cached at create time.
    ec2.delete_vpc(VpcId=vpc)
    expected_message = f"The vpc ID '{vpc}' does not exist"

    read_error = _error(lambda: ec2.describe_vpcs(VpcIds=[vpc]))
    assert (read_error["Code"], read_error["Message"]) == ("InvalidVpcID.NotFound", expected_message), (
        f"describing the deleted VPC {vpc!r} returned {read_error!r}, expected code "
        f"'InvalidVpcID.NotFound' and message {expected_message!r}"
    )
    mutate_error = _error(lambda: ec2.delete_vpc(VpcId=vpc))
    assert (mutate_error["Code"], mutate_error["Message"]) == ("InvalidVpcID.NotFound", expected_message), (
        f"a second delete of {vpc!r} returned {mutate_error!r}, expected code 'InvalidVpcID.NotFound' "
        f"and message {expected_message!r} — a mutation on a dead id must fail the same way an "
        f"independent read does"
    )

    after = _defaults(ec2)
    assert after == defaults, (
        f"after deleting the non-default probe, the region's default VPC(s) are {sorted(after)!r}, "
        f"expected {sorted(defaults)!r} unchanged — deleting a non-default VPC must not move the "
        f"default"
    )
    after_false = [
        v["VpcId"] for v in ec2.describe_vpcs(
            Filters=[{"Name": "vpc-id", "Values": [vpc]},
                     {"Name": "is-default", "Values": ["false"]}]
        )["Vpcs"]
    ]
    assert after_false == [], (
        f"the deleted VPC {vpc!r} still matches is-default=false: {after_false!r}"
    )


def _defaults(ec2) -> dict[str, bool]:
    """VpcId -> IsDefault for every VPC the is-default=true filter lists; each must report True."""
    listed = {v["VpcId"]: v["IsDefault"] for v in ec2.describe_vpcs(
        Filters=[{"Name": "is-default", "Values": ["true"]}])["Vpcs"]}
    assert all(flag is True for flag in listed.values()), (
        f"is-default=true listed VPCs whose own IsDefault field is not True: {listed!r}"
    )
    return listed


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; the resource's own not-found codes
    mean it is already gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> dict:
    """The AWS error ``fn()`` raises; raises AssertionError when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
