"""list-event-buses-name-prefix-over-256-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-event-buses-name-prefix-over-256-rejected"
GROUP = "listing"
SERVICES = ["events"]

_LIMIT = 256
# A fixed prefix one character past the limit, so the refusal text is the same on every run.
_TOO_LONG = "sim2real-prefix-" + "q" * (_LIMIT + 1 - len("sim2real-prefix-"))


def _refusal(call):
    """(code, message) of a call expected to be refused; a success raises, quoting the result."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _guarded(undo, *gone_codes):
    """Cleanup running ``undo``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _listed(events, prefix):
    """Every bus name ListEventBuses returns for ``prefix``, across all pages."""
    names = []
    kwargs = {"NamePrefix": prefix}
    while True:
        page = events.list_event_buses(**kwargs)
        names += [b["Name"] for b in page.get("EventBuses", [])]
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


def _converge(read, done, what):
    """Re-read until ``done(value)`` holds, a bounded wait for list visibility after a write."""
    for attempt in range(8):
        value = read()
        if done(value):
            return value
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"{what} never held; the last read listed {len(value)} bus(es)")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListEventBuses takes a NamePrefix of up to 256 characters, which matches a bus whose whole
    256-character name it is, and refuses a 257-character NamePrefix outright.
    """
    events = ctx.client("events")
    stem = ctx.unique_name("sim2real-np-")
    bus = stem + "z" * (_LIMIT - len(stem))
    assert len(bus) == _LIMIT, f"bus name is {len(bus)} characters, expected {_LIMIT}"

    arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_guarded(lambda n=bus: events.delete_event_bus(Name=n), "ResourceNotFoundException"))
    assert arn.endswith(f":event-bus/{bus}"), "the created bus ARN does not end in its 256-character name"

    at_limit = _converge(lambda: _listed(events, bus), lambda v: bus in v,
                         "the new bus listed under its full name")
    assert at_limit == [bus], (
        f"a {_LIMIT}-character NamePrefix equal to the bus name listed {len(at_limit)} bus(es), "
        f"matching the own bus: {bus in at_limit!r}"
    )
    shorter = _listed(events, bus[:-1])
    assert bus in shorter, "a 255-character NamePrefix of the bus name does not list the bus"

    code, message = _refusal(lambda: events.list_event_buses(NamePrefix=_TOO_LONG))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{_TOO_LONG}' at 'namePrefix' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT}",
    )
    assert (code, message) == expected, f"a {len(_TOO_LONG)}-character NamePrefix gave {(code, message)!r}"

    events.delete_event_bus(Name=bus)
    gone = _refusal(lambda: events.describe_event_bus(Name=bus))
    assert gone == ("ResourceNotFoundException", f"Event bus {bus} does not exist."), (
        f"DescribeEventBus after delete gave code {gone[0]!r}, message of {len(gone[1])} characters"
    )
    _converge(lambda: _listed(events, bus), lambda v: bus not in v,
              "the deleted bus dropping out of its full-name listing")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
