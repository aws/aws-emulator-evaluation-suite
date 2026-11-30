"""create-event-bus-name-outside-character-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-bus-name-outside-character-pattern-rejected"
GROUP = "event-bus"
SERVICES = ["events"]

_PATTERN = "[/\\.\\-_A-Za-z0-9]+"


def _create_refused(ctx, events, name: str, tag: list) -> tuple[str, str]:
    """(code, message) of a CreateEventBus expected to fail; a created bus is torn down, then raises."""
    try:
        got = events.create_event_bus(Name=name, Tags=tag)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_gone(lambda: events.delete_event_bus(Name=name), "ResourceNotFoundException"))
    raise AssertionError(f"CreateEventBus({name!r}) was expected to be refused but returned {got!r}")


def _gone(undo, missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


def _buses_with_prefix(events, prefix: str) -> list[str]:
    found, token = [], None
    while True:
        kw = {"NamePrefix": prefix}
        if token:
            kw["NextToken"] = token
        page = events.list_event_buses(**kw)
        found.extend(b["Name"] for b in page["EventBuses"])
        token = page.get("NextToken")
        if not token:
            return sorted(found)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEventBus refuses a name holding a character outside [/.-_A-Za-z0-9] and creates
    nothing, while a name that uses each allowed punctuation mark except '/' is created."""
    events = ctx.client("events")
    stem = ctx.unique_name("sim2real-evbpat-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    legal = f"{stem}.dot_under-dash"
    events.create_event_bus(Name=legal, Tags=tag)
    ctx.on_cleanup(_gone(lambda: events.delete_event_bus(Name=legal), "ResourceNotFoundException"))
    described = events.describe_event_bus(Name=legal)
    assert described["Name"] == legal, f"the legal bus reads back as {described['Name']!r}"
    assert described["Arn"] == f"arn:aws:events:{ctx.region}:{ctx.account}:event-bus/{legal}", (
        f"the legal bus has ARN of unexpected form ({len(described['Arn'])} chars)"
    )

    for bad in (f"{stem}@at", f"{stem} space", f"{stem}:colon"):
        got = _create_refused(ctx, events, bad, tag)
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{bad}' at 'name' failed to satisfy constraint: "
            f"Member must satisfy regular expression pattern: {_PATTERN}",
        )
        assert got == want, f"CreateEventBus({bad!r}) answered {got!r}, expected {want!r}"

    listed = _buses_with_prefix(events, stem)
    assert listed == [legal], f"buses under the check's prefix are {listed!r}, expected only the legal one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
