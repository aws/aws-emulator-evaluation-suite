"""monthly-cron-rule-round-trips-and-omits-event-pattern."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "monthly-cron-rule-round-trips-and-omits-event-pattern"
GROUP = "representation"
SERVICES = ["events"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A monthly cron rule round-trips byte-for-byte through DescribeRule and ListRules (leading
    zero kept, State ENABLED, default bus) and never-set EventPattern, RoleArn and ManagedBy stay
    absent.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-scheduled-rule-pattern.html
    """
    ev = ctx.client("events")
    tok = ctx.unique_name("sim2real-ebecs-")
    expr = "cron(05 23 27 * ? *)"
    arn = _rule(ctx, tok, ScheduleExpression=expr, Description="monthly scheduled ECS task")
    d = ev.describe_rule(Name=tok)
    got = {k: d.get(k) for k in ("Name", "Arn", "ScheduleExpression", "State", "Description", "EventBusName")}
    assert got == {"Name": tok, "Arn": arn, "ScheduleExpression": expr, "State": "ENABLED",
                   "Description": "monthly scheduled ECS task", "EventBusName": "default"}, (
        f"DescribeRule must round-trip the schedule rule, got {got!r}"
    )
    filled = sorted(k for k in ("EventPattern", "RoleArn", "ManagedBy") if k in d)
    assert filled == [], f"members never set must stay absent, DescribeRule carries {filled!r}"

    listed = ev.list_rules(NamePrefix=tok)["Rules"]
    assert [r["Name"] for r in listed] == [tok], f"ListRules by prefix must find exactly the rule, got {listed!r}"
    r = listed[0]
    assert (r["ScheduleExpression"], r["State"], r["Arn"]) == (expr, "ENABLED", arn), (
        f"ListRules must agree with DescribeRule, got {(r.get('ScheduleExpression'), r.get('State'), r.get('Arn'))!r}"
    )
    assert "EventPattern" not in r, f"ListRules must not invent an EventPattern, got {r.get('EventPattern')!r}"


_TAGS = {"sim2real:managed": "true", "sim2real": "eventbridge-ecs-trigger"}
_TEARDOWN_S = 300.0


def _quiet(what: str, fn) -> None:
    """A teardown step: raises unless the resource is already gone."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" not in code and code not in ("NoSuchEntity", "NoSuchBucket"):
            raise RuntimeError(f"{what}: {code}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


def _rule(ctx, name: str, **kwargs) -> str:
    """A rule on the default bus; its cleanup removes every target before the delete."""
    ev = ctx.client("events")
    arn = ev.put_rule(Name=name, Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()], **kwargs)["RuleArn"]

    def _drop() -> None:
        ids = [t["Id"] for t in ev.list_targets_by_rule(Rule=name).get("Targets", [])]
        if ids:
            ev.remove_targets(Rule=name, Ids=ids)
        ev.delete_rule(Name=name)

    ctx.on_cleanup(lambda: _quiet(f"rule {name}", _drop))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
