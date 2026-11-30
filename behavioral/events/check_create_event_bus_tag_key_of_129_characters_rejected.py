"""create-event-bus-tag-key-of-129-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-bus-tag-key-of-129-characters-rejected"
GROUP = "tagging"
SERVICES = ["events"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone (references/cleanup-and-leaks.md).
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _bus_tags(ev, arn: str, want_key: str) -> dict:
    """The bus's tags once ``want_key`` is among them, read for at most 60 s."""
    deadline = time.monotonic() + 60
    while True:
        found = {t["Key"]: t["Value"] for t in ev.list_tags_for_resource(ResourceARN=arn)["Tags"]}
        if want_key in found or time.monotonic() > deadline:
            return found
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateEventBus stores a tag key of exactly 128 characters and refuses a 129-character key,
    creating no bus for the refused request.
    """
    ev = ctx.client("events")
    longest_key = "Tk" * 64
    stored_bus = ctx.unique_name("sim2real-tagkey-ok-")
    created = ev.create_event_bus(
        Name=stored_bus,
        Tags=[{"Key": longest_key, "Value": "at-limit"}, {"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=stored_bus),
                             "ResourceNotFoundException"))
    arn = created["EventBusArn"]
    assert arn == f"arn:aws:events:{ctx.region}:{ctx.account}:event-bus/{stored_bus}", (
        f"CreateEventBus returned an ARN of unexpected form: {arn!r}"
    )
    stored = _bus_tags(ev, arn, longest_key)
    assert stored.get(longest_key) == "at-limit", (
        f"the 128-character tag key was not stored with its value; tags read back: {sorted(stored)!r}"
    )

    too_long_key = longest_key + "x"
    refused_bus = ctx.unique_name("sim2real-tagkey-no-")
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=refused_bus),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: ev.create_event_bus(
        Name=refused_bus,
        Tags=[{"Key": too_long_key, "Value": "past-limit"}, {"Key": "sim2real", "Value": CHECK}],
    ))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long_key}' at 'tags.1.member.key' failed to "
        "satisfy constraint: Member must have length less than or equal to 128",
    ), f"a 129-character tag key was answered with {got!r}"

    absent = _refusal(lambda: ev.describe_event_bus(Name=refused_bus))
    assert absent == ("ResourceNotFoundException", f"Event bus {refused_bus} does not exist."), (
        f"the refused CreateEventBus left a readable bus behind: {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
