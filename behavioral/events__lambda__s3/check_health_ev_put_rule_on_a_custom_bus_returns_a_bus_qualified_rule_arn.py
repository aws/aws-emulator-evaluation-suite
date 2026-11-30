"""health-ev-put-rule-on-a-custom-bus-returns-a-bus-qualified-rule-arn."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-ev-put-rule-on-a-custom-bus-returns-a-bus-qualified-rule-arn"
GROUP = "rule-config-round-trip"
SERVICES = ["events"]

@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rule on a custom bus gets ARN `rule/<bus>/<rule>`, a default-bus rule gets `rule/<rule>`,
    and `describe_rule` reports `EventBusName` for both (`default` for the second). A scoped
    invoke permission's `SourceArn` must match the bus-qualified form exactly.
    """
    ev = ctx.client("events")
    pattern = json.dumps({"source": ["sim2real.health.proxy"]})

    bus = ctx.unique_name("sim2real-scn-hev-bus-")

    def _drop_bus() -> None:
        try:
            ev.delete_event_bus(Name=bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_bus)
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])

    custom_rule = ctx.unique_name("sim2real-scn-hev-rule-")

    def _drop_custom_rule() -> None:
        try:
            ev.delete_rule(Name=custom_rule, EventBusName=bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_custom_rule)
    custom_arn = ev.put_rule(
        Name=custom_rule, EventBusName=bus, State="ENABLED", EventPattern=pattern,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]

    default_rule = ctx.unique_name("sim2real-scn-hev-dflt-")

    def _drop_default_rule() -> None:
        try:
            ev.delete_rule(Name=default_rule)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_default_rule)
    default_arn = ev.put_rule(
        Name=default_rule, State="DISABLED", EventPattern=pattern,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]

    assert custom_arn.endswith(f":rule/{bus}/{custom_rule}"), (
        f"the custom-bus rule arn is {custom_arn!r}; real AWS qualifies it with the bus as "
        f"rule/<bus>/<rule>"
    )
    assert default_arn.endswith(f":rule/{default_rule}"), (
        f"the default-bus rule arn is {default_arn!r}; real AWS leaves it unqualified"
    )
    assert f"/{bus}/" not in default_arn, (
        f"the default-bus rule arn carries a bus segment: {default_arn!r}"
    )
    assert custom_arn.count("/") == default_arn.count("/") + 1, (
        f"the two arn forms have the same depth: {custom_arn!r} vs {default_arn!r}"
    )

    described_custom = ev.describe_rule(Name=custom_rule, EventBusName=bus)
    assert described_custom["Arn"] == custom_arn, (
        f"describe_rule reports {described_custom['Arn']!r}, put_rule returned {custom_arn!r}"
    )
    assert described_custom["EventBusName"] == bus, (
        f"describe_rule reports EventBusName {described_custom['EventBusName']!r}"
    )
    described_default = ev.describe_rule(Name=default_rule)
    assert described_default["EventBusName"] == "default", (
        f"a rule created without EventBusName describes as "
        f"{described_default['EventBusName']!r}; real AWS reports the literal 'default'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
