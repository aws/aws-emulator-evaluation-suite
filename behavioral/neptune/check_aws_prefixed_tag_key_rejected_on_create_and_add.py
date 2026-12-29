"""aws-prefixed-tag-key-rejected-on-create-and-add."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-prefixed-tag-key-rejected-on-create-and-add"
GROUP = "negative-classes"
SERVICES = ["neptune"]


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _tag_map(neptune, arn: str) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in neptune.list_tags_for_resource(ResourceName=arn)["TagList"]}


def _await_key(ctx, neptune, arn: str, key: str) -> dict[str, str]:
    """Read the tags until ``key`` shows; a tag write may reach readers late."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        current = _tag_map(neptune, arn)
        if key in current:
            return current
        if time.monotonic() > deadline:
            raise AssertionError(f"tag {key!r} never appeared; last read {current!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tag key prefixed aws: is refused on create and on AddTagsToResource, the whole request
    fails with no group or tag applied, and the unreserved neighbour key aws-note is taken.
    """
    neptune = ctx.client("neptune")
    refused_name = ctx.unique_name("sim2real-nptrsvtag-x-").lower()
    name = ctx.unique_name("sim2real-nptrsvtag-").lower()
    family = "neptune1.4"
    ctx.on_cleanup(_teardown(
        lambda n=refused_name: neptune.delete_db_cluster_parameter_group(
            DBClusterParameterGroupName=n),
        "DBParameterGroupNotFound"))

    on_create = _refusal(lambda: neptune.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=refused_name, DBParameterGroupFamily=family,
        Description="create carrying a reserved tag key",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "aws:note", "Value": "x"}],
    ))
    want_aws = ("InvalidParameterValue", 'Tag keys cannot start with the reserved prefix "aws:".')
    assert on_create == want_aws, f"create with tag key 'aws:note' gave {on_create!r}, expected {want_aws!r}"
    absent = _refusal(lambda: neptune.describe_db_cluster_parameter_groups(
        DBClusterParameterGroupName=refused_name))
    want_absent = ("DBParameterGroupNotFound", f"DBClusterParameterGroup not found: {refused_name}")
    assert absent == want_absent, f"the refused create left {absent!r}, expected {want_absent!r}"

    arn = neptune.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=name, DBParameterGroupFamily=family,
        Description="reserved tag key subject",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBClusterParameterGroup"]["DBClusterParameterGroupArn"]
    ctx.on_cleanup(_teardown(
        lambda n=name: neptune.delete_db_cluster_parameter_group(DBClusterParameterGroupName=n),
        "DBParameterGroupNotFound"))

    mixed = _refusal(lambda: neptune.add_tags_to_resource(
        ResourceName=arn,
        Tags=[{"Key": "batch-ok", "Value": "1"}, {"Key": "aws:note", "Value": "2"}],
    ))
    assert mixed == want_aws, f"add with key 'aws:note' beside a valid key gave {mixed!r}, expected {want_aws!r}"

    # The control is written after the refusals, so a read that shows it would show them too.
    neptune.add_tags_to_resource(ResourceName=arn, Tags=[{"Key": "aws-note", "Value": "3"}])
    seen = _await_key(ctx, neptune, arn, "aws-note")
    want_tags = {"sim2real": CHECK, "aws-note": "3"}
    assert seen == want_tags, f"tags after the refused and accepted adds were {seen!r}, expected {want_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
