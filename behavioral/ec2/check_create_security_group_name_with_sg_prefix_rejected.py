"""create-security-group-name-with-sg-prefix-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-security-group-name-with-sg-prefix-rejected"
GROUP = "security-group-naming"
SERVICES = ["ec2"]

_VPC_CIDR = "10.73.0.0/16"
_SG_ID = re.compile(r"sg-[0-9a-f]{8,17}")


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


def _refused_create(ctx, ec2, vpc_id: str, name: str) -> tuple:
    """(code, message) of a CreateSecurityGroup expected to be refused; a success raises."""
    try:
        made = ec2.create_security_group(GroupName=name, Description="sim2real naming probe",
                                         VpcId=vpc_id,
                                         TagSpecifications=_tag_spec("security-group", name))
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    gid = made["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=gid), "InvalidGroup.NotFound"))
    raise AssertionError(f"CreateSecurityGroup accepted the name {name!r}, which starts with sg-")


def _groups_named(ec2, vpc_id: str, names: list) -> list:
    pages = ec2.get_paginator("describe_security_groups").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": names}])
    return [g["GroupName"] for p in pages for g in p["SecurityGroups"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSecurityGroup refuses a GroupName that starts with sg- with InvalidParameterValue and
    creates nothing, while the same name with one leading character is accepted in the same VPC.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateSecurityGroup.html
    """
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-sgpfx-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR,
                            TagSpecifications=_tag_spec("vpc", base))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    refused_name = f"sg-{base}"
    code, msg = _refused_create(ctx, ec2, vpc_id, refused_name)
    assert (code, msg) == ("InvalidParameterValue", (
        f"Value ({refused_name}) for parameter GroupName is invalid. "
        "Group names may not be in the format sg-*."
    )), (
        f"a GroupName starting with sg- was answered {code!r}: {msg!r}"
    )

    control_name = f"x{refused_name}"
    made = ec2.create_security_group(GroupName=control_name, Description="sim2real naming probe",
                                     VpcId=vpc_id,
                                     TagSpecifications=_tag_spec("security-group", control_name))
    control_id = made["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=control_id),
                         "InvalidGroup.NotFound"))
    assert _SG_ID.fullmatch(control_id), f"the control group id reads {control_id!r}"

    deadline = time.monotonic() + 60
    while True:
        seen = _groups_named(ec2, vpc_id, [control_name, refused_name])
        if control_name in seen or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == [control_name], (
        f"the VPC lists groups {seen!r} under the two names; expected only the control "
        f"{control_name!r}, and nothing for the refused sg- name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
