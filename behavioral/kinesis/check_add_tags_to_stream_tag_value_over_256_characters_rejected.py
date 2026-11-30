"""add-tags-to-stream-tag-value-over-256-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-to-stream-tag-value-over-256-characters-rejected"
GROUP = "tagging"
SERVICES = ["kinesis"]

# Codes a stream answers for a short while after it first reports ACTIVE.
WARMING = {"ResourceNotFoundException", "ResourceInUseException"}

VALUE_MAX = 256


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


def _drop_stream(kin, name: str) -> None:
    """Delete the stream once it leaves CREATING, then wait until it is gone."""
    for attempt in range(8):
        try:
            kin.delete_stream(StreamName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _stream_tags(kin, name: str) -> dict:
    found: dict = {}
    start = None
    while True:
        kwargs = {"StreamName": name}
        if start:
            kwargs["ExclusiveStartTagKey"] = start
        page = kin.list_tags_for_stream(**kwargs)
        for tag in page["Tags"]:
            found[tag["Key"]] = tag.get("Value")
        if not page["HasMoreTags"]:
            return found
        start = page["Tags"][-1]["Key"]


def _await_tags(kin, name: str, want: dict, budget_s: float = 30.0) -> dict:
    """Poll the stream's tags until they equal ``want``; the tag read may lag the write."""
    deadline = time.monotonic() + budget_s
    while True:
        held = _stream_tags(kin, name)
        if held == want or time.monotonic() > deadline:
            return held
        time.sleep(2)


def _await_addressable(kin, name: str, budget_s: float = 60.0) -> list[dict]:
    """The stream's shards, polled until a stream just reported ACTIVE answers ListShards."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return kin.list_shards(StreamName=name)["Shards"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in WARMING or time.monotonic() > deadline:
                raise
        time.sleep(2)


@tags(
    "axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
)
def run(ctx) -> None:
    """AddTagsToStream stores a 256-character tag value and refuses a 257-character one,
    leaving the stored value untouched.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-tagval-")
    kin.create_stream(
        StreamName=name, ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kin, n))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    _await_addressable(kin, name)

    at_limit = "a" * VALUE_MAX
    kin.add_tags_to_stream(StreamName=name, Tags={"note": at_limit})
    first = {"sim2real": CHECK, "note": at_limit}
    held = _await_tags(kin, name, first)
    assert held == first, (
        f"a {VALUE_MAX}-character value was not stored as sent; the stream holds "
        f"{ {k: len(v or '') for k, v in held.items()}!r} (value lengths)"
    )

    past_limit = "b" * (VALUE_MAX + 1)
    got = _refusal(lambda: kin.add_tags_to_stream(StreamName=name, Tags={"note": past_limit}))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{{note={past_limit}}}' at 'tags' failed to satisfy "
        f"constraint: Map value must satisfy constraint: [Member must have length less than or "
        f"equal to {VALUE_MAX}, Member must have length greater than or equal to 0]",
    )
    assert got == want, f"a {VALUE_MAX + 1}-character value answered {got!r}, expected {want!r}"

    held = _await_tags(kin, name, first)
    assert held == first, (
        f"the refused value replaced the stored one; value lengths are now "
        f"{ {k: len(v or '') for k, v in held.items()}!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
