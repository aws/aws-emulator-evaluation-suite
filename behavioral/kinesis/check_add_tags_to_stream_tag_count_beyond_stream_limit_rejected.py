"""add-tags-to-stream-tag-count-beyond-stream-limit-rejected."""
from __future__ import annotations

import string
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-to-stream-tag-count-beyond-stream-limit-rejected"
GROUP = "tagging"
SERVICES = ["kinesis"]

# Two-letter keys "aA".."hS": their sorted order is also the order the service echoes a map in.
_KEYS = [p + c for p in "abcdefgh" for c in string.ascii_uppercase][:201]


def _drop_stream(kinesis, name: str):
    """Teardown deleting the stream; only its own not-found answer counts as already gone."""

    def drop() -> None:
        try:
            kinesis.delete_stream(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return drop


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _stored_tags(kinesis, name: str) -> dict:
    """All tags on the stream, following ListTagsForStream's key cursor."""
    found: dict = {}
    cursor = None
    while True:
        page = kinesis.list_tags_for_stream(
            StreamName=name, **({"ExclusiveStartTagKey": cursor} if cursor else {})
        )
        found.update({t["Key"]: t.get("Value") for t in page["Tags"]})
        if not page["HasMoreTags"]:
            return found
        cursor = page["Tags"][-1]["Key"]


def _await_tags(kinesis, name: str, want: dict) -> None:
    """Poll the stream's tags until they equal ``want``; a write may surface in reads late."""
    seen: dict = {}
    for _ in range(10):
        seen = _stored_tags(kinesis, name)
        if seen == want:
            return
        time.sleep(2)
    raise AssertionError(f"stream tags never became the {len(want)} written; last read {seen!r}")


def _ready_shards(kinesis, name: str) -> list:
    """The stream's shards once ListShards serves it; an ACTIVE stream can briefly read as absent."""
    attempt = 0
    while True:
        try:
            return kinesis.list_shards(StreamName=name)["Shards"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt >= 9:
                raise
        time.sleep(min(2 ** attempt, 8))
        attempt += 1


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddTagsToStream refuses an empty map and one over 200 entries on validation, refuses any call
    taking a stream past 50 tags with nothing stored, and accepts exactly 50."""
    kinesis = ctx.client("kinesis")
    unchecked = ctx.client("kinesis", config=Config(parameter_validation=False))
    stream = ctx.unique_name("sim2real-tagcap-")

    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"}
    )
    ctx.on_cleanup(_drop_stream(kinesis, stream))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    _ready_shards(kinesis, stream)
    arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    over_limit = (
        f"Failed to add tags to resource {arn} under account {ctx.account} because a given "
        "resource cannot have more than 50 tags associated with it."
    )

    got = _refusal(lambda: unchecked.add_tags_to_stream(StreamName=stream, Tags={}))
    want = ("ValidationException", "1 validation error detected: Value '{}' at 'tags' failed to "
            "satisfy constraint: Member must have length greater than or equal to 1")
    assert got == want, f"an empty Tags map: expected {want!r}, got {got!r}"

    rendered = ", ".join(f"{k}=v" for k in _KEYS)
    got = _refusal(lambda: unchecked.add_tags_to_stream(
        StreamName=stream, Tags={k: "v" for k in _KEYS}
    ))
    want = ("ValidationException", f"1 validation error detected: Value '{{{rendered}}}' at 'tags' "
            "failed to satisfy constraint: Member must have length less than or equal to 200")
    assert got == want, f"a 201-entry Tags map: expected {want!r}, got {got!r}"

    for count in (200, 51):
        got = _refusal(lambda n=count: kinesis.add_tags_to_stream(
            StreamName=stream, Tags={k: "v" for k in _KEYS[:n]}
        ))
        assert got == ("InvalidArgumentException", over_limit), (
            f"a {count}-entry Tags map: expected InvalidArgumentException {over_limit!r}, got {got!r}"
        )
    stored = _stored_tags(kinesis, stream)
    assert stored == {}, f"refused AddTagsToStream calls left tags behind: {sorted(stored)!r}"

    fifty = {k: f"val-{k}" for k in _KEYS[:50]}
    kinesis.add_tags_to_stream(StreamName=stream, Tags=fifty)
    _await_tags(kinesis, stream, fifty)

    got = _refusal(lambda: kinesis.add_tags_to_stream(StreamName=stream, Tags={_KEYS[50]: "v"}))
    assert got == ("InvalidArgumentException", over_limit), (
        f"a 51st tag on a stream holding 50: expected {over_limit!r}, got {got!r}"
    )
    stored = _stored_tags(kinesis, stream)
    assert stored == fifty, f"the refused 51st tag changed the stored set to {sorted(stored)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
