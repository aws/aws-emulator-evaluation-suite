"""update-table-misspelled-stream-view-type-rejected-and-enables-no-stream."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-misspelled-stream-view-type-rejected-and-enables-no-stream"
GROUP = "negative-boundary"
SERVICES = ["dynamodb"]

#: A table update settles to ACTIVE within this deadline.
_ACTIVE_DEADLINE_S = 180


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Enabling a stream with an unknown StreamViewType is a ValidationException naming the valid set, and no stream is created.

    The corrected view type then enables the stream, so the refusal is pinned to the one bad value.
    """
    ddb = ctx.client("dynamodb")
    streams = ctx.client("dynamodbstreams")
    name = ctx.unique_name("sim2real-ddbview-")
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    _wait_active(ddb, name)

    got = _error(lambda: ddb.update_table(TableName=name, StreamSpecification={
        "StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGE"}))
    assert got == ("ValidationException",
                   "1 validation error detected: Value 'NEW_AND_OLD_IMAGE' at "
                   "'streamSpecification.streamViewType' failed to satisfy constraint: Member must "
                   "satisfy enum value set: [OLD_IMAGE, KEYS_ONLY, NEW_AND_OLD_IMAGES, NEW_IMAGE]"), (
        f"enabling a stream with the misspelled view type gave {got!r}")

    desc = ddb.describe_table(TableName=name)["Table"]
    assert "StreamSpecification" not in desc and "LatestStreamArn" not in desc, (
        f"the refused update left StreamSpecification {desc.get('StreamSpecification')!r} and "
        f"LatestStreamArn present={('LatestStreamArn' in desc)}; no stream may exist")
    listed = streams.list_streams(TableName=name)["Streams"]
    assert listed == [], f"ListStreams for the table reports {len(listed)} stream(s) after the refusal"

    ddb.update_table(TableName=name, StreamSpecification={
        "StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"})
    desc = _wait_active(ddb, name)
    assert desc["StreamSpecification"] == {"StreamEnabled": True,
                                           "StreamViewType": "NEW_AND_OLD_IMAGES"}, (
        f"the corrected update left StreamSpecification {desc.get('StreamSpecification')!r}")
    arn = desc["LatestStreamArn"]
    listed = [s["StreamArn"] for s in streams.list_streams(TableName=name)["Streams"]]
    assert listed == [arn], (
        f"ListStreams for the table reports {len(listed)} stream(s), expected exactly the one the "
        f"corrected update created")
    view = streams.describe_stream(StreamArn=arn)["StreamDescription"]["StreamViewType"]
    assert view == "NEW_AND_OLD_IMAGES", f"DescribeStream reports view type {view!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


def _wait_active(ddb, name: str) -> dict:
    """DescribeTable polled until the table is ACTIVE; raises at the deadline."""
    deadline = time.monotonic() + _ACTIVE_DEADLINE_S
    while True:
        desc = ddb.describe_table(TableName=name)["Table"]
        if desc["TableStatus"] == "ACTIVE":
            return desc
        assert time.monotonic() < deadline, f"table stuck in {desc['TableStatus']!r}"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
