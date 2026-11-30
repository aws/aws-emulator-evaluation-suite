"""describe-event-bus-name-or-arn-outside-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-event-bus-name-or-arn-outside-pattern-rejected"
GROUP = "event-bus"
SERVICES = ["events"]

_NAME_OR_ARN = (
    "(arn:aws[\\w-]*:events:[a-z]+-[a-z]+-[\\w-]+:[0-9]{12}:event-bus\\/)?[/\\.\\-_A-Za-z0-9]+"
)


def _describe_refused(events, name: str) -> tuple[str, str]:
    """(code, message) of a DescribeEventBus expected to fail; an answer raises with what came back."""
    try:
        got = events.describe_event_bus(Name=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"DescribeEventBus({name!r}) was expected to be refused but returned {got!r}")


def _gone(undo, missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeEventBus resolves an owned bus by name and by its full ARN, but refuses a name with a
    character outside the pattern and an ARN whose account is not 12 digits, quoting the pattern."""
    events = ctx.client("events")
    name = ctx.unique_name("sim2real-evbdesc-")
    created = events.create_event_bus(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone(lambda: events.delete_event_bus(Name=name), "ResourceNotFoundException"))
    arn = created["EventBusArn"]

    by_name = events.describe_event_bus(Name=name)
    by_arn = events.describe_event_bus(Name=arn)
    assert (by_name["Name"], by_name["Arn"]) == (name, arn), (
        f"by name the bus reads as {by_name['Name']!r} with an ARN equal to the created one: "
        f"{by_name['Arn'] == arn}"
    )
    assert (by_arn["Name"], by_arn["Arn"]) == (name, arn), (
        f"by ARN the bus reads as {by_arn['Name']!r} with an ARN equal to the created one: "
        f"{by_arn['Arn'] == arn}"
    )

    short_account = f"arn:aws:events:{ctx.region}:{ctx.account[:11]}:event-bus/{name}"
    for bad in (f"{name}#hash", short_account):
        got = _describe_refused(events, bad)
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{bad}' at 'name' failed to satisfy constraint: "
            f"Member must satisfy regular expression pattern: {_NAME_OR_ARN}",
        )
        shown = f"answered {got!r}, expected {want!r}".replace(ctx.account[:11], "<account>")
        assert got == want, f"DescribeEventBus of a malformed name {shown}"

    again = events.describe_event_bus(Name=name)
    assert again["Arn"] == arn, "the bus no longer resolves by name after the refused reads"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
