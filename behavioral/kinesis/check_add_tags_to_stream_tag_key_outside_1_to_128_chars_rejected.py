"""add-tags-to-stream-tag-key-outside-1-to-128-chars-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-to-stream-tag-key-outside-1-to-128-chars-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

_BOUND_MESSAGE = (
    "1 validation error detected: Value '{{{key}=x}}' at 'tags' failed to satisfy constraint: "
    "Map keys must satisfy constraint: [Member must have length less than or equal to 128, "
    "Member must have length greater than or equal to 1]"
)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_stream(kin, name):
    """Delete the stream and wait until it is gone."""
    try:
        kin.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _keys_until(kin, name, want):
    """Poll ListTagsForStream until its key set equals ``want``."""
    seen = None
    for attempt in range(10):
        seen = {t["Key"] for t in kin.list_tags_for_stream(StreamName=name)["Tags"]}
        if seen == want:
            return seen
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"stream tag keys are {sorted(seen)!r}, expected {sorted(want)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddTagsToStream stores a 128-character tag key and refuses a 129-character or empty one,
    storing nothing from the refused requests.
    """
    kin = ctx.client("kinesis")
    # The SDK checks the lower bound itself; its validation is off so the empty key reaches AWS.
    unchecked = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-tagkey-")

    kin.create_stream(
        StreamName=name, ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _drop_stream(kin, name))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    longest = "L" * 128
    too_long = "T" * 129

    kin.add_tags_to_stream(StreamName=name, Tags={longest: "x"})
    _keys_until(kin, name, {"sim2real", longest})

    got = _refusal(lambda: kin.add_tags_to_stream(StreamName=name, Tags={too_long: "x"}))
    assert got == ("ValidationException", _BOUND_MESSAGE.format(key=too_long)), (
        f"a 129-character tag key was answered with {got[0]!r}: {got[1][-160:]!r}"
    )

    got = _refusal(lambda: unchecked.add_tags_to_stream(StreamName=name, Tags={"": "x"}))
    assert got == ("ValidationException", _BOUND_MESSAGE.format(key="")), (
        f"an empty tag key was answered with {got!r}"
    )

    final = {t["Key"]: t["Value"] for t in kin.list_tags_for_stream(StreamName=name)["Tags"]}
    assert final == {"sim2real": CHECK, longest: "x"}, (
        f"after the refusals the stream holds keys of lengths {sorted(len(k) for k in final)!r}, "
        "expected only the marker and the 128-character key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
