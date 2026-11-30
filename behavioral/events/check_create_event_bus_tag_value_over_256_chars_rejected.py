"""create-event-bus-tag-value-over-256-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-bus-tag-value-over-256-chars-rejected"
GROUP = "tag-value-bounds"
SERVICES = ["events"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateEventBus refuses a tag value of 257 characters and creates no bus, while the same call
    with a 256-character value creates it, and both that value and an empty one read back intact.
    """
    events = ctx.client("events")
    name = ctx.unique_name("sim2real-tagbus-")
    long_value = ("boundaryvalue" * 20)[:256]
    owner = {"Key": "sim2real", "Value": CHECK}

    # Registered first: a wrongly accepted refused call would otherwise leave this bus behind.
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=name),
                             "ResourceNotFoundException"))
    over = long_value + "z"
    got = _refusal(lambda: events.create_event_bus(
        Name=name, Tags=[owner, {"Key": "limit", "Value": over}]))
    want = ("ValidationException",
            f"1 validation error detected: Value '{over}' at 'tags.2.member.value' failed to "
            "satisfy constraint: Member must have length less than or equal to 256")
    assert got == want, f"a 257-character tag value answered {got!r}, expected {want!r}"

    absent = _refusal(lambda: events.describe_event_bus(Name=name))
    want_absent = ("ResourceNotFoundException", f"Event bus {name} does not exist.")
    assert absent == want_absent, (
        f"after the refused create, DescribeEventBus answered {absent!r}, expected {want_absent!r}"
    )

    created = events.create_event_bus(
        Name=name,
        Tags=[owner, {"Key": "limit", "Value": long_value}, {"Key": "blank", "Value": ""}])
    arn = created["EventBusArn"]
    assert arn == f"arn:aws:events:{ctx.region}:{ctx.account}:event-bus/{name}", (
        f"the created bus has ARN of shape {arn.split(':')[:3]!r}, not this bus's ARN"
    )
    described = events.describe_event_bus(Name=name)
    assert described["Name"] == name, f"DescribeEventBus named {described['Name']!r}"

    read = {t["Key"]: t["Value"] for t in events.list_tags_for_resource(ResourceARN=arn)["Tags"]}
    want_tags = {"sim2real": CHECK, "limit": long_value, "blank": ""}
    assert read == want_tags, (
        f"ListTagsForResource returned {sorted(read.items())!r}, expected the three tags sent"
    )
    assert len(read["limit"]) == 256, f"the 256-character value read back as {len(read['limit'])}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
