"""update-action-applies-status-description-and-property-changes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-action-applies-status-description-and-property-changes"
GROUP = "lineage"
SERVICES = ["sagemaker"]

_ACTION_ARN = re.compile(r"^arn:aws[a-z\-]*:sagemaker:[a-z0-9\-]+:(\d{12}):action/(.+)$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str):
    """Re-read until ``done(value)`` holds, within the check's remaining time; raise otherwise."""
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(10.0, min(120.0, left - 30.0))
    delay = 0.5
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read was {value!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 2)


def _summaries_for_source(sm, source_uri: str) -> list:
    out = []
    for page in sm.get_paginator("list_actions").paginate(SourceUri=source_uri):
        out.extend(page.get("ActionSummaries", []))
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateAction sets the new status and description, overwrites and removes the named
    properties while keeping the rest, and leaves source and type untouched on later reads.
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-upd-action-")
    source_uri = f"s3://{name}-src/model.tar.gz"

    created = sm.create_action(
        ActionName=name,
        Source={"SourceUri": source_uri, "SourceType": "ModelArtifact"},
        ActionType="ModelDeployment",
        Description="before the update",
        Status="InProgress",
        Properties={"stage": "train", "owner": "team-a", "keep": "yes"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["ActionArn"]
    ctx.on_cleanup(_teardown(lambda n=name: sm.delete_action(ActionName=n), "ResourceNotFound"))
    m = _ACTION_ARN.match(arn)
    assert m and m.group(1) == ctx.account and m.group(2) == name, (
        f"CreateAction returned an ARN not of the form arn:<partition>:sagemaker:<region>:"
        f"<this account>:action/<name>: {arn!r}"
    )

    before = sm.describe_action(ActionName=name)
    assert before["Status"] == "InProgress", f"status before the update: {before['Status']!r}"

    updated = sm.update_action(
        ActionName=name,
        Status="Completed",
        Description="after the update",
        Properties={"stage": "deploy", "added": "new"},
        PropertiesToRemove=["owner"],
    )
    assert updated["ActionArn"] == arn, (
        f"UpdateAction returned an ARN other than the created action's: "
        f"same={updated['ActionArn'] == arn}"
    )

    after = _wait_for(
        ctx,
        lambda: sm.describe_action(ActionName=name),
        lambda d: d.get("Status") == "Completed",
        "DescribeAction never showed the updated status Completed",
    )
    assert after["Description"] == "after the update", (
        f"description after the update: {after.get('Description')!r}"
    )
    assert after["Properties"] == {"stage": "deploy", "added": "new", "keep": "yes"}, (
        "expected stage overwritten, added set, owner removed and keep untouched; "
        f"got {after.get('Properties')!r}"
    )
    assert after["Source"]["SourceUri"] == source_uri, (
        f"source URI changed by the update: {after['Source'].get('SourceUri')!r}"
    )
    assert after["Source"].get("SourceType") == "ModelArtifact", (
        f"source type changed by the update: {after['Source'].get('SourceType')!r}"
    )
    assert after["ActionType"] == "ModelDeployment", (
        f"action type changed by the update: {after.get('ActionType')!r}"
    )
    assert after["LastModifiedTime"] >= after["CreationTime"], (
        f"LastModifiedTime {after['LastModifiedTime']!r} precedes CreationTime "
        f"{after['CreationTime']!r}"
    )

    # A description-only update leaves the status and properties as the first update set them.
    sm.update_action(ActionName=name, Description="second pass")
    again = _wait_for(
        ctx,
        lambda: sm.describe_action(ActionName=name),
        lambda d: d.get("Description") == "second pass",
        "DescribeAction never showed the second description",
    )
    assert again["Status"] == "Completed", (
        f"a description-only update changed the status to {again.get('Status')!r}"
    )
    assert again["Properties"] == {"stage": "deploy", "added": "new", "keep": "yes"}, (
        f"a description-only update changed the properties to {again.get('Properties')!r}"
    )

    listed = _wait_for(
        ctx,
        lambda: _summaries_for_source(sm, source_uri),
        lambda s: any(x.get("ActionName") == name and x.get("Status") == "Completed" for x in s),
        "ListActions filtered by the source URI never showed the action as Completed",
    )
    assert [x["ActionArn"] == arn for x in listed] == [True], (
        f"ListActions by this check's own source URI returned {len(listed)} summaries, "
        "expected exactly the created action"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
