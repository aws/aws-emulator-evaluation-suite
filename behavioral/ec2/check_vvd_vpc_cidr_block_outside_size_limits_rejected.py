"""vvd-vpc-cidr-block-outside-size-limits-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "vvd-vpc-cidr-block-outside-size-limits-rejected"
GROUP = "vpc-substrate"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateVpc enforces the documented /16..the/28 CIDR window: a block one bit past either
    edge is rejected as InvalidVpc.Range with AWS's exact message, while both edges themselves
    are accepted."""
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-vvd-size-")

    for cidr in ("10.0.0.0/15", "10.0.0.0/29"):
        code, message = _error(lambda c=cidr: ec2.create_vpc(CidrBlock=c, TagSpecifications=[
            {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}]))
        assert (code, message) == ("InvalidVpc.Range", f"The CIDR '{cidr}' is invalid."), (
            f"a {cidr} VPC raised {(code, message)!r}"
        )
    leaked = ec2.describe_vpcs(Filters=[{"Name": "tag:Name", "Values": [tag]}])["Vpcs"]
    assert leaked == [], f"the refused CreateVpc calls left VPCs behind: {leaked!r}"

    # Positive controls: both edges of the window, /16 and /28, are themselves valid.
    for cidr in ("10.0.0.0/16", "10.0.0.0/28"):
        vpc = _vpc(ctx, ec2, tag, cidr)
        got = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["CidrBlock"]
        assert got == cidr, f"the {cidr} VPC reads {got!r}"


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. A call that SUCCEEDS is the strongest finding a negative
    can make, so it raises rather than returning a falsy sentinel that reads like a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only its own not-found codes mean gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _vpc(ctx, ec2, tag: str, cidr: str) -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    return vpc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
