"""create-security-group-description-over-255-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-security-group-description-over-255-chars-rejected"
GROUP = "security-group-naming"
SERVICES = ["ec2"]

_VPC_CIDR = "10.74.0.0/16"
_LIMIT = 255


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _undo(fn, *gone: str):
    """A cleanup that raises on any failure but the resource's own not-found codes."""
    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_it


def _create(ctx, ec2, vpc_id: str, name: str, description: str) -> str:
    gid = ec2.create_security_group(GroupName=name, Description=description, VpcId=vpc_id,
                                    TagSpecifications=_tag_spec("security-group", name))["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=gid), "InvalidGroup.NotFound"))
    return gid


def _refusal(ctx, ec2, vpc_id: str, name: str, description: str) -> tuple:
    """(code, message) of a create expected to be refused; a success raises."""
    try:
        gid = _create(ctx, ec2, vpc_id, name, description)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a {len(description)}-character description was accepted as {gid!r}")


def _described(ec2, vpc_id: str, names: list) -> dict:
    pages = ec2.get_paginator("describe_security_groups").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": names}])
    return {g["GroupName"]: g["Description"] for p in pages for g in p["SecurityGroups"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateSecurityGroup stores a 255-character Description verbatim and refuses a 256-character
    one with InvalidParameterValue, creating no group for the refused request.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/creating-security-groups.html
    """
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-sgdesc-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR,
                            TagSpecifications=_tag_spec("vpc", base))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    at_limit = ("Allowed chars ._-:/()#,@[]+=&;{}!$* " * 8)[:_LIMIT]
    over_limit = at_limit + "z"
    assert (len(at_limit), len(over_limit)) == (_LIMIT, _LIMIT + 1), (
        f"built descriptions of {len(at_limit)} and {len(over_limit)} characters"
    )

    long_name = f"{base}-long"
    code, msg = _refusal(ctx, ec2, vpc_id, long_name, over_limit)
    assert (code, msg) == ("InvalidParameterValue", (
        "Invalid security group description. Valid descriptions are strings less than "
        f"{_LIMIT + 1} characters from the following set:  a-zA-Z0-9. _-:/()#,@[]+=&;{{}}!$*"
    )), (
        f"a {_LIMIT + 1}-character description was answered {code!r}: {msg!r}"
    )

    edge_name = f"{base}-edge"
    _create(ctx, ec2, vpc_id, edge_name, at_limit)

    deadline = time.monotonic() + 60
    while True:
        seen = _described(ec2, vpc_id, [edge_name, long_name])
        if edge_name in seen or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == {edge_name: at_limit}, (
        f"the VPC lists {seen!r} under the two names; expected only {edge_name!r} with its "
        f"{_LIMIT}-character description stored verbatim"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
