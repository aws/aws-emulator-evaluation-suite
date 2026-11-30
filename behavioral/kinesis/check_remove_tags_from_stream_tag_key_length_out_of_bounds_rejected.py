"""remove-tags-from-stream-tag-key-length-out-of-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-tags-from-stream-tag-key-length-out-of-bounds-rejected"
GROUP = "tagging"
SERVICES = ["kinesis"]

_LONGEST_KEY = "k" * 128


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


def _keys(kin, name: str) -> set[str]:
    return {t["Key"] for t in kin.list_tags_for_stream(StreamName=name)["Tags"]}


def _settled_keys(kin, name: str, want: set[str]) -> set[str]:
    """The stream's tag keys once they equal ``want``, or the last read after a bounded poll."""
    seen = _keys(kin, name)
    for _ in range(10):
        if seen == want:
            break
        time.sleep(1)
        seen = _keys(kin, name)
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """RemoveTagsFromStream refuses an empty tag key and one of 129 characters, removing nothing,
    and removes a 128-character key while leaving the stream's other tags in place.
    """
    kin = ctx.client("kinesis")
    raw = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-rmkey-")

    kin.create_stream(
        StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK, _LONGEST_KEY: "edge", "keep": "yes"},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kin, n))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    initial = _settled_keys(kin, name, {"sim2real", _LONGEST_KEY, "keep"})
    assert initial == {"sim2real", _LONGEST_KEY, "keep"}, (
        f"the new stream carries keys {sorted(initial)!r}"
    )

    empty = _refusal(lambda: raw.remove_tags_from_stream(StreamName=name, TagKeys=[""]))
    assert empty == (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'tagKeys' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length less than or equal to 128, "
        "Member must have length greater than or equal to 1]",
    ), f"an empty tag key answered {empty!r}"

    too_long = "k" * 129
    long_got = _refusal(lambda: raw.remove_tags_from_stream(StreamName=name, TagKeys=[too_long]))
    assert long_got == (
        "ValidationException",
        f"1 validation error detected: Value '[{too_long}]' at 'tagKeys' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must have length less than or "
        "equal to 128, Member must have length greater than or equal to 1]",
    ), f"a 129-character tag key answered {long_got!r}"

    kept = _keys(kin, name)
    assert kept == {"sim2real", _LONGEST_KEY, "keep"}, (
        f"after the refused removals the keys are {sorted(kept)!r}"
    )

    kin.remove_tags_from_stream(StreamName=name, TagKeys=[_LONGEST_KEY])
    left = _settled_keys(kin, name, {"sim2real", "keep"})
    assert left == {"sim2real", "keep"}, f"removing the 128-character key left {sorted(left)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
