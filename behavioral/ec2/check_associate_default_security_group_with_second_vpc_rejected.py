"""associate-default-security-group-with-second-vpc-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-default-security-group-with-second-vpc-rejected"
GROUP = "security-group-vpc-associations"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _until(read, done, what, budget_s=180.0):
    """Reads ``read()`` until ``done`` holds for it; raises naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _shaped(value, pattern, what):
    """Returns ``value`` once it fullmatches the documented id form ``pattern``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} id {value!r} does not match {pattern}"
    return value


def _tagged(kind, name, check):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": check}]}]


def _delete_vpc(ec2, vpc_id):
    """Deletes a VPC, waiting out a released interface that still holds it for a moment."""
    for attempt in range(8):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _associations(ec2, group_id, vpc_id):
    return ec2.describe_security_group_vpc_associations(
        Filters=[{"Name": "group-id", "Values": [group_id]}, {"Name": "vpc-id", "Values": [vpc_id]}]
    )["SecurityGroupVpcAssociations"]


def _disassociate(ec2, group_id, vpc_id):
    if not _associations(ec2, group_id, vpc_id):
        return
    ec2.disassociate_security_group_vpc(GroupId=group_id, VpcId=vpc_id)
    _until(lambda: _associations(ec2, group_id, vpc_id), lambda a: not a, "the association to go away")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A VPC's default security group cannot be associated with a second VPC (InvalidParameterValue)
    and gains no association, while a non-default group of the same VPC associates with it.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgassoc-dflt-")
    home = ec2.create_vpc(CidrBlock="10.95.0.0/16", TagSpecifications=_tagged("vpc", name, CHECK))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=home: _delete_vpc(ec2, v))
    _shaped(home, r"vpc-[0-9a-f]+", "the first VPC")
    other = ec2.create_vpc(CidrBlock="10.96.0.0/16", TagSpecifications=_tagged("vpc", name, CHECK))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=other: _delete_vpc(ec2, v))
    _shaped(other, r"vpc-[0-9a-f]+", "the second VPC")
    assert other != home, "the two VPCs came back under one id"
    ec2.get_waiter("vpc_available").wait(VpcIds=[home, other], WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    defaults = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [home]}, {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    assert len(defaults) == 1, f"a new VPC should hold exactly one default group, found {len(defaults)}"
    default_group = _shaped(defaults[0]["GroupId"], r"sg-[0-9a-f]+", "the default group")

    def associate_default():
        return ec2.associate_security_group_vpc(GroupId=default_group, VpcId=other)

    try:
        refused = _refusal(associate_default)
    finally:
        ctx.on_cleanup(lambda g=default_group, v=other: _disassociate(ec2, g, v))
    expected = ("InvalidParameterValue",
                "Security Group VPC association functionality is not supported for a default or legacy security group.")
    assert refused == expected, f"associating the default group gave {refused!r}, expected {expected!r}"
    none = ec2.describe_security_group_vpc_associations(
        Filters=[{"Name": "group-id", "Values": [default_group]}])["SecurityGroupVpcAssociations"]
    assert none == [], f"the refused request left associations for the default group: {none!r}"

    group = ec2.create_security_group(VpcId=home, GroupName=name, Description="sim2real shared group",
                                      TagSpecifications=_tagged("security-group", name, CHECK))["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
    _shaped(group, r"sg-[0-9a-f]+", "the security group")
    assert group != default_group, "the new group came back under the default group's id"
    started = ec2.associate_security_group_vpc(GroupId=group, VpcId=other)["State"]
    ctx.on_cleanup(lambda g=group, v=other: _disassociate(ec2, g, v))
    assert started in ("associating", "associated"), f"AssociateSecurityGroupVpc answered State {started!r}"
    done = _until(lambda: _associations(ec2, group, other),
                  lambda a: len(a) == 1 and a[0]["State"] == "associated", "the association to read associated")
    assert (done[0]["GroupId"], done[0]["VpcId"]) == (group, other), f"the association reads {done[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
