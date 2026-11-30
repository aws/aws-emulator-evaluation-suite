"""remove-tags-from-stream-more-than-50-keys-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-tags-from-stream-more-than-50-keys-rejected"
GROUP = "tagging"
SERVICES = ["kinesis"]

# Codes a stream answers for a short while after it first reports ACTIVE.
WARMING = {"ResourceNotFoundException", "ResourceInUseException"}

KEYS_MAX = 50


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
    """RemoveTagsFromStream refuses a list of 51 tag keys and removes nothing, while a list of
    exactly 50 keys, some of them never set, removes the tags it names.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-untag50-")
    kin.create_stream(
        StreamName=name, ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kin, n))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    _await_addressable(kin, name)

    kin.add_tags_to_stream(StreamName=name, Tags={"tier": "gold", "team": "ingest"})
    present = {"sim2real": CHECK, "tier": "gold", "team": "ingest"}
    held = _await_tags(kin, name, present)
    assert held == present, f"the stream holds {held!r} after tagging, expected {present!r}"

    unset = [f"absent-{i:02d}" for i in range(KEYS_MAX)]
    too_many = ["tier", "team", *unset[: KEYS_MAX - 1]]
    got = _refusal(lambda: kin.remove_tags_from_stream(StreamName=name, TagKeys=too_many))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join(too_many)}]' at 'tagKeys' failed to "
        f"satisfy constraint: Member must have length less than or equal to {KEYS_MAX}",
    )
    assert got == want, f"{len(too_many)} tag keys answered {got!r}, expected {want!r}"

    held = _await_tags(kin, name, present)
    assert held == present, f"the refused removal changed the tags to {held!r}"

    at_limit = ["tier", "team", *unset[: KEYS_MAX - 2]]
    kin.remove_tags_from_stream(StreamName=name, TagKeys=at_limit)
    remaining = {"sim2real": CHECK}
    held = _await_tags(kin, name, remaining)
    assert held == remaining, (
        f"removing {len(at_limit)} keys left {held!r}, expected only {remaining!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
