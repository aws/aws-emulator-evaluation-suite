"""delete-rule-name-over-64-chars-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-rule-name-over-64-chars-rejected"
GROUP = "rule-name-bounds"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteRule refuses a 65-character and an empty name without touching the 64-character rule
    the long name extends; that rule then deletes by its own name and is gone afterwards.
    """
    events = ctx.client("events")
    # The SDK rejects an empty required string locally; the service must answer it itself.
    unchecked = ctx.client("events", config=Config(parameter_validation=False))

    bus = ctx.unique_name("sim2real-delbus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    base = ctx.unique_name("sim2real-delrule-")
    rule = (base + "-" + "r" * 64)[:64]
    assert len(rule) == 64, f"rule name has {len(rule)} characters, expected 64"
    events.put_rule(Name=rule, EventBusName=bus, State="DISABLED",
                    EventPattern=json.dumps({"source": ["sim2real.delete.bounds"]}),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    over = rule + "x"
    got = _refusal(lambda: events.delete_rule(Name=over, EventBusName=bus))
    want = ("ValidationException",
            f"1 validation error detected: Value '{over}' at 'name' failed to satisfy constraint: "
            "Member must have length less than or equal to 64")
    assert got == want, f"a 65-character rule name answered {got!r}, expected {want!r}"

    code, message = _refusal(lambda: unchecked.delete_rule(Name="", EventBusName=bus))
    # An empty name breaks two constraints; the clause order is not documented, so compare as a set.
    header, _, body = message.partition(": ")
    clause = "Value '' at 'name' failed to satisfy constraint: Member must "
    want_clauses = {clause + r"satisfy regular expression pattern: [\.\-_A-Za-z0-9]+",
                    clause + "have length greater than or equal to 1"}
    empty = (code, header, set(body.split("; ")))
    want_empty = ("ValidationException", "2 validation errors detected", want_clauses)
    assert empty == want_empty, f"an empty rule name answered {empty!r}, expected {want_empty!r}"

    kept = events.describe_rule(Name=rule, EventBusName=bus)
    assert kept["Name"] == rule and kept["State"] == "DISABLED", (
        f"after the refused deletes the rule read back as {kept.get('Name')!r}/{kept.get('State')!r}"
    )

    events.delete_rule(Name=rule, EventBusName=bus)
    gone = _refusal(lambda: events.describe_rule(Name=rule, EventBusName=bus))
    want_gone = ("ResourceNotFoundException", f"Rule {rule} does not exist on EventBus {bus}.")
    assert gone == want_gone, f"the deleted rule read back as {gone!r}, expected {want_gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
