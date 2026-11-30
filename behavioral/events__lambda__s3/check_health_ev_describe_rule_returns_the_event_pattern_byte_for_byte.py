"""health-ev-describe-rule-returns-the-event-pattern-byte-for-byte."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-ev-describe-rule-returns-the-event-pattern-byte-for-byte"
GROUP = "rule-config-round-trip"
SERVICES = ["events"]

@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`describe_rule` returns `EventPattern` as the caller's exact bytes: an indented and a compact
    spelling of one pattern each come back unchanged, so a caller diffing what it submitted against
    what it reads back sees no spurious drift.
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

    pattern = {"source": ["aws.health"], "detail-type": ["AWS Health Event"]}
    spellings = {"indented": json.dumps(pattern, indent=2),
                 "compact": json.dumps(pattern, separators=(",", ":"))}
    observed = {}
    for label, text in spellings.items():
        rule = ctx.unique_name(f"sim2real-scn-hev-{label}-")

        def _drop(name: str = rule) -> None:
            try:
                ev.delete_rule(Name=name, EventBusName=bus)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise

        ctx.on_cleanup(_drop)
        ev.put_rule(Name=rule, EventBusName=bus, State="ENABLED", EventPattern=text,
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
        observed[label] = ev.describe_rule(Name=rule, EventBusName=bus)["EventPattern"]

    assert observed["indented"] == spellings["indented"], (
        f"an indented pattern came back as {observed['indented']!r}; real AWS returns the caller's "
        f"bytes, newlines and all"
    )
    assert observed["compact"] == spellings["compact"], (
        f"a compact pattern came back as {observed['compact']!r}"
    )
    assert observed["indented"] != observed["compact"], (
        f"both spellings came back as {observed['compact']!r} — the service normalised the pattern"
    )
    assert json.loads(observed["indented"]) == json.loads(observed["compact"]) == pattern, (
        "the two round-tripped patterns are not semantically the pattern that was submitted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
