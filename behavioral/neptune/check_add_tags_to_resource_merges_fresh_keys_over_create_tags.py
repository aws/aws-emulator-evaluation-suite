"""add-tags-to-resource-merges-fresh-keys-over-create-tags."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-to-resource-merges-fresh-keys-over-create-tags"
GROUP = "tagging"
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


def _tag_map(neptune, arn: str) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in neptune.list_tags_for_resource(ResourceName=arn)["TagList"]}


def _await_tags(ctx, neptune, arn: str, settled) -> dict[str, str]:
    """Read the tags until ``settled(tags)`` holds; a tag write may reach readers late."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        current = _tag_map(neptune, arn)
        if settled(current):
            return current
        if time.monotonic() > deadline:
            raise AssertionError(f"tags never settled; last read {current!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AddTagsToResource merges into the tags a create set: fresh keys are added with their values,
    a repeated key takes the new value, every other tag stays, and a removed key alone is dropped.
    """
    neptune = ctx.client("neptune")
    name = ctx.unique_name("sim2real-npttagmerge-").lower()
    created = {"sim2real": CHECK, "stage": "created", "owner team": "graph/ops"}

    arn = neptune.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=name, DBParameterGroupFamily="neptune1.4",
        Description="tag merge subject",
        Tags=[{"Key": k, "Value": v} for k, v in created.items()],
    )["DBClusterParameterGroup"]["DBClusterParameterGroupArn"]
    ctx.on_cleanup(_teardown(
        lambda n=name: neptune.delete_db_cluster_parameter_group(DBClusterParameterGroupName=n),
        "DBParameterGroupNotFound"))

    initial = _await_tags(ctx, neptune, arn, lambda t: len(t) >= len(created))
    assert initial == created, f"create tags read back as {initial!r}, expected {created!r}"

    added = {"cost-center": "4471", "env:tier": "sandbox+blue", "stage": "tagged"}
    neptune.add_tags_to_resource(
        ResourceName=arn, Tags=[{"Key": k, "Value": v} for k, v in added.items()])
    merged_want = {**created, **added}
    merged = _await_tags(ctx, neptune, arn, lambda t: t.get("stage") == "tagged" and len(t) >= 5)
    assert merged == merged_want, f"after AddTagsToResource the tags were {merged!r}, expected {merged_want!r}"
    for key, value in added.items():
        assert merged.get(key) == value, f"tag {key!r} read back as {merged.get(key)!r}, sent {value!r}"

    neptune.remove_tags_from_resource(ResourceName=arn, TagKeys=["cost-center"])
    after_remove_want = {k: v for k, v in merged_want.items() if k != "cost-center"}
    after_remove = _await_tags(ctx, neptune, arn, lambda t: "cost-center" not in t)
    assert after_remove == after_remove_want, (
        f"after removing 'cost-center' the tags were {after_remove!r}, expected {after_remove_want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
