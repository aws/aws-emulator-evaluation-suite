"""add-tags-to-stream-off-pattern-stream-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-to-stream-off-pattern-stream-name-rejected"
GROUP = "input-validation"
SERVICES = ["kinesis"]


def _refusal(call):
    """Run ``call`` and return its (code, message); an accepted call is itself a failure."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call was accepted where a refusal was expected")


def _await_active(kinesis, name, budget_s=180.0):
    deadline = time.monotonic() + budget_s
    while True:
        status = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"][
            "StreamStatus"
        ]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {status!r} for {budget_s}s, expected ACTIVE")
        time.sleep(2)


def _drop_stream(kinesis, name):
    """Delete the stream and wait until DescribeStreamSummary no longer finds it."""
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _tag_map(kinesis, name):
    pairs = kinesis.list_tags_for_stream(StreamName=name, Limit=50)
    assert pairs["HasMoreTags"] is False, "a stream with two tags reports more tags to page"
    return {t["Key"]: t["Value"] for t in pairs["Tags"]}


def _await_tags(kinesis, name, want, budget_s=30.0):
    """Poll ListTagsForStream until the tag map equals ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        have = _tag_map(kinesis, name)
        if have == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream tags are {have!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddTagsToStream refuses a StreamName outside [a-zA-Z0-9_.-]+ with ValidationException and
    tags nothing, while the same tags sent with the stream's own name are stored."""
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kds-tagname-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kinesis, n))
    _await_active(kinesis, name)
    _await_tags(kinesis, name, {"sim2real": CHECK})

    new_tags = {"cost-centre": "ledger-7"}
    off_pattern = f"{name}:v1"
    got = _refusal(lambda: kinesis.add_tags_to_stream(StreamName=off_pattern, Tags=new_tags))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{off_pattern}' at 'streamName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+",
    )
    assert got == expected, f"off-pattern StreamName: expected {expected!r}, got {got!r}"
    have = _tag_map(kinesis, name)
    assert have == {"sim2real": CHECK}, f"the refused call changed the stream's tags to {have!r}"

    kinesis.add_tags_to_stream(StreamName=name, Tags=new_tags)
    _await_tags(kinesis, name, {"sim2real": CHECK, **new_tags})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
