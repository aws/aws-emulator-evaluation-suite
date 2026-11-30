"""add-tags-to-stream-name-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-to-stream-name-length-bounds-rejected"
GROUP = "tagging"
SERVICES = ["kinesis"]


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


def _await_listed(kinesis, name: str, want: list) -> None:
    """Poll ListTagsForStream until it returns ``want``; a tag write may surface in reads late."""
    seen: list = []
    for _ in range(10):
        seen = kinesis.list_tags_for_stream(StreamName=name)["Tags"]
        if seen == want:
            return
        time.sleep(2)
    raise AssertionError(f"a 128-character stream name must accept tags; last read {seen!r}")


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
    """AddTagsToStream tags a stream whose name is the full 128 characters, and refuses a
    129-character or empty StreamName on validation without touching the stream's tags."""
    kinesis = ctx.client("kinesis")
    unchecked = ctx.client("kinesis", config=Config(parameter_validation=False))
    stem = ctx.unique_name("sim2real-namelen-")
    stream = stem + "z" * (128 - len(stem))
    too_long = stream + "z"

    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"}
    )
    ctx.on_cleanup(_drop_stream(kinesis, stream))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    _ready_shards(kinesis, stream)

    kinesis.add_tags_to_stream(StreamName=stream, Tags={"edge": "max-name"})
    _await_listed(kinesis, stream, [{"Key": "edge", "Value": "max-name"}])

    got = _refusal(lambda: unchecked.add_tags_to_stream(StreamName=too_long, Tags={"edge": "x"}))
    want = ("ValidationException", f"1 validation error detected: Value '{too_long}' at "
            "'streamName' failed to satisfy constraint: Member must have length less than or "
            "equal to 128")
    assert got == want, f"a 129-character StreamName: expected {want!r}, got {got!r}"

    got = _refusal(lambda: unchecked.add_tags_to_stream(StreamName="", Tags={"edge": "x"}))
    want = ("ValidationException", "2 validation errors detected: Value '' at 'streamName' failed "
            "to satisfy constraint: Member must satisfy regular expression pattern: "
            "[a-zA-Z0-9_.-]+; Value '' at 'streamName' failed to satisfy constraint: Member must "
            "have length greater than or equal to 1")
    assert got == want, f"an empty StreamName: expected {want!r}, got {got!r}"

    listed = kinesis.list_tags_for_stream(StreamName=stream)["Tags"]
    assert listed == [{"Key": "edge", "Value": "max-name"}], (
        f"the refused calls altered the stream's tags to {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
