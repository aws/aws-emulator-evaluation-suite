"""add-tags-to-stream-stream-arn-length-out-of-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-to-stream-stream-arn-length-out-of-bounds-rejected"
GROUP = "tagging"
SERVICES = ["kinesis"]

# A documentation account keeps the over-long ARN free of any real identity.
_DOC_ACCOUNT = "111122223333"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone_ok(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_stream(kin, name: str) -> None:
    _gone_ok(lambda: kin.delete_stream(StreamName=name))
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _tag_map(kin, name: str) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in kin.list_tags_for_stream(StreamName=name)["Tags"]}


def _settled_tags(kin, name: str, want: dict[str, str]) -> dict[str, str]:
    """The stream's tags once they equal ``want``, or the last read after a bounded poll."""
    seen = _tag_map(kin, name)
    for _ in range(10):
        if seen == want:
            break
        time.sleep(1)
        seen = _tag_map(kin, name)
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """AddTagsToStream tags a stream addressed by its own ARN, and refuses a StreamARN of 2049
    characters with a validation error, adding no tag.
    """
    kin = ctx.client("kinesis")
    raw = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-arnlen-")

    kin.create_stream(
        StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kin, n))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]

    kin.add_tags_to_stream(StreamARN=arn, Tags={"owner": "by-arn"})
    tagged = _settled_tags(kin, name, {"sim2real": CHECK, "owner": "by-arn"})
    assert tagged == {"sim2real": CHECK, "owner": "by-arn"}, (
        f"tagging by the stream's own ARN left {tagged!r}"
    )

    prefix = f"arn:aws:kinesis:{ctx.region}:{_DOC_ACCOUNT}:stream/"
    long_arn = prefix + "s" * (2049 - len(prefix))
    assert len(long_arn) == 2049, f"built an ARN of {len(long_arn)} characters"
    got = _refusal(lambda: raw.add_tags_to_stream(StreamARN=long_arn, Tags={"owner": "too-long"}))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{long_arn}' at 'streamARN' failed to satisfy "
        "constraint: Member must have length less than or equal to 2048",
    ), f"a 2049-character StreamARN answered {got!r}"

    after = _tag_map(kin, name)
    assert after == {"sim2real": CHECK, "owner": "by-arn"}, (
        f"after the refused call the stream is tagged {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
