"""create-security-group-description-with-non-ascii-letter-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-security-group-description-with-non-ascii-letter-rejected"
GROUP = "security-group-naming"
SERVICES = ["ec2"]

_VPC_CIDR = "10.75.0.0/16"
_PLAIN = "Cafe tier (port 443) #1: web+api=on; {blue/green} [a,b] @ops !$*& v1.2_x-y"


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
    raise AssertionError(f"the description {description!r} was accepted as {gid!r}")


def _described(ec2, vpc_id: str, names: list) -> dict:
    pages = ec2.get_paginator("describe_security_groups").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": names}])
    return {g["GroupName"]: g["Description"] for p in pages for g in p["SecurityGroups"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateSecurityGroup refuses a Description holding a non-ASCII letter with
    InvalidParameterValue, while the same text in plain ASCII and every listed symbol is stored.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/creating-security-groups.html
    """
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-sgchr-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR,
                            TagSpecifications=_tag_spec("vpc", base))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    accented = _PLAIN.replace("Cafe", "Café", 1)
    assert accented != _PLAIN, f"no accented letter was introduced into {_PLAIN!r}"

    bad_name = f"{base}-accent"
    code, msg = _refusal(ctx, ec2, vpc_id, bad_name, accented)
    assert (code, msg) == ("InvalidParameterValue", (
        f"Value ({accented}) for parameter GroupDescription is invalid. "
        "Character sets beyond ASCII are not supported."
    )), (
        f"a description with an accented letter was answered {code!r}: {msg!r}"
    )

    plain_name = f"{base}-plain"
    _create(ctx, ec2, vpc_id, plain_name, _PLAIN)

    deadline = time.monotonic() + 60
    while True:
        seen = _described(ec2, vpc_id, [plain_name, bad_name])
        if plain_name in seen or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == {plain_name: _PLAIN}, (
        f"the VPC lists {seen!r} under the two names; expected only {plain_name!r} with its "
        f"plain-ASCII description stored verbatim"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
