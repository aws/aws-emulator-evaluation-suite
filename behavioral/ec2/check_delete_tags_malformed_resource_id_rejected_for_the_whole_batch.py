"""delete-tags-malformed-resource-id-rejected-for-the-whole-batch."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-tags-malformed-resource-id-rejected-for-the-whole-batch"
GROUP = "tagging"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) the call is refused with; an accepted call raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _tags_on(ec2, resource_id: str) -> dict[str, str]:
    seen: dict[str, str] = {}
    for page in ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [resource_id]}]
    ):
        seen.update({t["Key"]: t["Value"] for t in page["Tags"]})
    return seen


def _wait_for(read, want, what: str, budget_s: float = 90.0):
    deadline = time.monotonic() + budget_s
    got = read()
    while got != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(2)
        got = read()
    return got


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DeleteTags batch that lists one malformed resource id is refused as a whole: the valid
    resource beside it keeps the tag, and the batch without the bad id then deletes it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteTags.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-dtm-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.75.0.0/16",
        TagSpecifications=[
            {
                "ResourceType": "vpc",
                "Tags": [{"Key": "sim2real", "Value": label}, {"Key": "cost", "Value": "lab"}],
            }
        ],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    tagged = {"sim2real": label, "cost": "lab"}
    _wait_for(lambda: _tags_on(ec2, vpc_id), tagged, "tags after create")

    bad = "vpc-not-a-hex-id"
    got = _refused(lambda: ec2.delete_tags(Resources=[vpc_id, bad], Tags=[{"Key": "cost"}]))
    assert got == ("InvalidID", f"The ID '{bad}' is not valid"), (
        f"a malformed resource id in DeleteTags was refused with {got!r}"
    )

    kept = _tags_on(ec2, vpc_id)
    assert kept == tagged, f"the refused batch still changed the valid VPC's tags to {kept!r}"

    ec2.delete_tags(Resources=[vpc_id], Tags=[{"Key": "cost"}])
    _wait_for(lambda: _tags_on(ec2, vpc_id), {"sim2real": label}, "after the valid batch")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
