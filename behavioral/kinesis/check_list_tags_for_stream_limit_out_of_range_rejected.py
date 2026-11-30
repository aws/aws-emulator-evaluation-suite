"""list-tags-for-stream-limit-out-of-range-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-stream-limit-out-of-range-rejected"
GROUP = "tagging"
SERVICES = ["kinesis"]

_TAGS = {"sim2real": CHECK, "tier": "gold", "zone": "west"}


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListTagsForStream honours a Limit of 1 and of 50 and refuses 0 and 51 with a validation
    error; the refusals leave the stream's tags as they were.
    """
    kin = ctx.client("kinesis")
    raw = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-tlim-")

    kin.create_stream(
        StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kin, n))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    one = kin.list_tags_for_stream(StreamName=name, Limit=1)
    assert len(one["Tags"]) == 1 and one["HasMoreTags"] is True, (
        f"Limit=1 over three tags returned {one['Tags']!r} with HasMoreTags={one['HasMoreTags']!r}"
    )
    fifty = kin.list_tags_for_stream(StreamName=name, Limit=50)
    assert {t["Key"]: t["Value"] for t in fifty["Tags"]} == _TAGS, (
        f"Limit=50 returned {fifty['Tags']!r}, expected {_TAGS!r}"
    )
    assert fifty["HasMoreTags"] is False, f"Limit=50 set HasMoreTags={fifty['HasMoreTags']!r}"

    low = _refusal(lambda: raw.list_tags_for_stream(StreamName=name, Limit=0))
    assert low == (
        "ValidationException",
        "1 validation error detected: Value '0' at 'limit' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    ), f"Limit=0 answered {low!r}"
    high = _refusal(lambda: raw.list_tags_for_stream(StreamName=name, Limit=51))
    assert high == (
        "ValidationException",
        "1 validation error detected: Value '51' at 'limit' failed to satisfy constraint: "
        "Member must have value less than or equal to 50",
    ), f"Limit=51 answered {high!r}"

    arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    after = kin.list_tags_for_resource(ResourceARN=arn)["Tags"]
    assert {t["Key"]: t["Value"] for t in after} == _TAGS, (
        f"after the refused listings the stream is tagged {after!r}, expected {_TAGS!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
