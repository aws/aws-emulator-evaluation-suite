"""put-rule-and-create-archive-or-patterns-over-one-thousand-combinations-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rule-and-create-archive-or-patterns-over-one-thousand-combinations-rejected"
GROUP = "event-pattern-limits"
SERVICES = ["events"]

_TOO_MANY = (
    "InvalidEventPatternException",
    "Event pattern is not valid. Reason: Or operator is producing over 1000 rule combinations",
)


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, but AWS refuses it: {answer!r}")


def _three_way_or(source: str, colours: int, sizes: int, shapes: int) -> dict:
    """A pattern whose three nested `$or` arrays yield colours * sizes * shapes combinations."""
    return {
        "source": [source],
        "detail": {
            "$or": [{"colour": [f"c{i}"]} for i in range(colours)],
            "dims": {
                "$or": [{"size": [f"s{i}"]} for i in range(sizes)],
                "form": {"$or": [{"shape": [f"p{i}"]} for i in range(shapes)]},
            },
        },
    }


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutRule and CreateArchive accept a pattern whose `$or` arrays multiply to 1000 combinations
    and refuse one at 1100, storing no rule or archive and leaving an existing rule's pattern as is.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    source = ctx.unique_name("sim2real.orcombo.")
    at_limit = _three_way_or(source, 10, 10, 10)
    past_limit = _three_way_or(source, 10, 10, 11)
    assert len(json.dumps(past_limit)) < 2048, "the refused pattern must stay under the size bound"

    bus = ctx.unique_name("sim2real-orcombo-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "EventBusArn"
    ]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    # The neighbour at the bound: a rule holding exactly 1000 combinations is stored as sent.
    kept = ctx.unique_name("sim2real-orcombo-kept-")
    events.put_rule(Name=kept, EventBusName=bus, EventPattern=json.dumps(at_limit),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=kept, EventBusName=bus),
                             "ResourceNotFoundException"))
    stored = json.loads(events.describe_rule(Name=kept, EventBusName=bus)["EventPattern"])
    assert stored == at_limit, f"the 1000-combination rule was stored as {stored!r}"

    # A new rule past the bound is refused and never created.
    fresh = ctx.unique_name("sim2real-orcombo-new-")
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=fresh, EventBusName=bus),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: events.put_rule(Name=fresh, EventBusName=bus,
                                           EventPattern=json.dumps(past_limit)))
    assert got == _TOO_MANY, f"PutRule with 1100 combinations returned {got!r}"
    missing = _refusal(lambda: events.describe_rule(Name=fresh, EventBusName=bus))
    assert missing == ("ResourceNotFoundException",
                       f"Rule {fresh} does not exist on EventBus {bus}."), (
        f"reading the refused rule returned {missing!r}"
    )

    # Replacing the stored rule's pattern past the bound is refused; the rule keeps its pattern.
    got = _refusal(lambda: events.put_rule(Name=kept, EventBusName=bus,
                                           EventPattern=json.dumps(past_limit)))
    assert got == _TOO_MANY, f"PutRule replacing a pattern with 1100 combinations returned {got!r}"
    after = json.loads(events.describe_rule(Name=kept, EventBusName=bus)["EventPattern"])
    assert after == at_limit, f"after the refused update the rule holds {after!r}"

    # The archive surface draws the same line.
    archived = ctx.unique_name("sim2real-orcombo-arc-")
    events.create_archive(ArchiveName=archived, EventSourceArn=bus_arn,
                          EventPattern=json.dumps(at_limit), RetentionDays=1)
    ctx.on_cleanup(_teardown(lambda: events.delete_archive(ArchiveName=archived),
                             "ResourceNotFoundException"))
    held = json.loads(events.describe_archive(ArchiveName=archived)["EventPattern"])
    assert held == at_limit, f"the 1000-combination archive holds {held!r}"

    refused_archive = ctx.unique_name("sim2real-orcombo-noarc-")
    ctx.on_cleanup(_teardown(lambda: events.delete_archive(ArchiveName=refused_archive),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: events.create_archive(ArchiveName=refused_archive,
                                                 EventSourceArn=bus_arn,
                                                 EventPattern=json.dumps(past_limit),
                                                 RetentionDays=1))
    assert got == _TOO_MANY, f"CreateArchive with 1100 combinations returned {got!r}"
    absent = _refusal(lambda: events.describe_archive(ArchiveName=refused_archive))
    assert absent == ("ResourceNotFoundException", f"Archive {refused_archive} does not exist."), (
        f"reading the refused archive returned {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
