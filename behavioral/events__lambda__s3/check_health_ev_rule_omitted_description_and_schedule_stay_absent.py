"""health-ev-rule-omitted-description-and-schedule-stay-absent."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-ev-rule-omitted-description-and-schedule-stay-absent"
GROUP = "rule-config-round-trip"
SERVICES = ["events"]

@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rule created with only a name, a bus, a state and a pattern describes back with exactly
    `Arn, CreatedBy, EventBusName, EventPattern, Name, State` — `Description`, `ScheduleExpression`,
    `RoleArn` and `ManagedBy` are absent, not empty — and setting a description makes only that key appear.
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-scn-hev-bus-")

    def _drop_bus() -> None:
        try:
            ev.delete_event_bus(Name=bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_bus)
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])

    bare = ctx.unique_name("sim2real-scn-hev-bare-")

    def _drop_bare() -> None:
        try:
            ev.delete_rule(Name=bare, EventBusName=bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_bare)
    ev.put_rule(Name=bare, EventBusName=bus, State="ENABLED",
                EventPattern=json.dumps({"source": ["aws.health"]}),
                Tags=[{"Key": "sim2real", "Value": CHECK}])

    described = ev.describe_rule(Name=bare, EventBusName=bus)
    reported = sorted(k for k in described if k != "ResponseMetadata")
    assert reported == ["Arn", "CreatedBy", "EventBusName", "EventPattern", "Name", "State"], (
        f"describe_rule reports {reported!r} for a minimally-specified rule; real AWS reports exactly "
        f"those six and omits every unset optional"
    )
    for absent in ("Description", "ScheduleExpression", "RoleArn", "ManagedBy"):
        assert absent not in described, (
            f"the unset {absent!r} came back as {described.get(absent)!r}; real AWS omits the key"
        )
    assert described["State"] == "ENABLED", (
        f"the rule state is {described['State']!r}, created ENABLED"
    )

    described_rule = ctx.unique_name("sim2real-scn-hev-desc-")

    def _drop_described() -> None:
        try:
            ev.delete_rule(Name=described_rule, EventBusName=bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_described)
    text = "sim2real health export rule"
    ev.put_rule(Name=described_rule, EventBusName=bus, State="ENABLED", Description=text,
                EventPattern=json.dumps({"source": ["aws.health"]}),
                Tags=[{"Key": "sim2real", "Value": CHECK}])
    with_description = ev.describe_rule(Name=described_rule, EventBusName=bus)
    assert with_description["Description"] == text, (
        f"a set description came back as {with_description.get('Description')!r}"
    )
    assert "ScheduleExpression" not in with_description, (
        f"setting a description made ScheduleExpression appear as "
        f"{with_description.get('ScheduleExpression')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
