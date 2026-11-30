"""ruler-logs-only-warning-and-error-events."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ruler-logs-only-warning-and-error-events"
GROUP = "vended-logs"
SERVICES = ["amp", "logs"]

_SETUP_BUDGET_S = 240
_DELIVERY_BUDGET_S = 480

_SUCCEEDING_EXPR = "vector(1)"
# Matching on no labels against two series: this evaluation fails on every run, with no samples.
_FAILING_EXPR = (
    'vector(1) + on() (label_replace(vector(1), "side", "a", "", "")'
    ' or label_replace(vector(1), "side", "b", "", ""))'
)


def _rules_yaml(group: str, quiet: str, failing: str, quiet_expr: str) -> bytes:
    return (
        "groups:\n"
        f"  - name: {group}\n"
        "    interval: 1m\n"
        "    rules:\n"
        f"      - record: {quiet}\n"
        f"        expr: '{quiet_expr}'\n"
        f"      - record: {failing}\n"
        f"        expr: '{_FAILING_EXPR}'\n"
    ).encode()


def _names(event: dict) -> str | None:
    message = event.get("message")
    return message.get("name") if isinstance(message, dict) else None


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, budget_s: float) -> float:
    """``budget_s``, capped so the wait ends while the check still has time for its teardown."""
    left = ctx.time_left()
    return min(budget_s, left - 60) if left is not None else budget_s


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value once ``budget_s`` passes."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _gone(read) -> bool:
    """True once ``read()`` is refused with ResourceNotFoundException."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_and_wait(delete, read, what: str) -> None:
    """Delete, then wait until ``read()`` is not found: AMP refuses a parent's delete meanwhile."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(lambda: _gone(read), bool, f"{what} deletion", 240)


def _ruler_events(logs, log_group: str) -> list[dict]:
    """Every JSON object event in the group."""
    found = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=log_group):
        for event in page["events"]:
            try:
                parsed = json.loads(event["message"])
            except json.JSONDecodeError:
                continue  # a plain-text line is no ruler event
            if isinstance(parsed, dict):
                found.append(parsed)
    return found


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/prometheus/latest/userguide/AMP-Ruler.html
@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:eventing", "concern:data-plane",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """The Ruler logs only warning and error events: a rule that evaluates cleanly beside a failing one
    in the same group is never logged, and once it is changed to fail its ERROR event appears.

    Reference: https://docs.aws.amazon.com/prometheus/latest/userguide/CW-logs.html
    """
    amp = ctx.client("amp")
    logs = ctx.client("logs")
    marker = {"sim2real": CHECK}

    log_group = "/aws/vendedlogs/" + ctx.unique_name("sim2real-xsvc-amp-levels-")
    logs.create_log_group(logGroupName=log_group, tags=marker)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=log_group),
                             "ResourceNotFoundException"))
    group_arn = logs.describe_log_groups(logGroupNamePrefix=log_group)["logGroups"][0]["arn"]

    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-xsvc-amp-ws-"), tags=marker
    )["workspaceId"]
    ctx.on_cleanup(lambda: _delete_and_wait(
        lambda: amp.delete_workspace(workspaceId=workspace_id),
        lambda: amp.describe_workspace(workspaceId=workspace_id), "workspace",
    ))
    _wait_for(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        lambda s: s == "ACTIVE", "workspace ACTIVE", _budget(ctx, _SETUP_BUDGET_S),
    )

    amp.create_logging_configuration(workspaceId=workspace_id, logGroupArn=group_arn)
    ctx.on_cleanup(lambda: _delete_and_wait(
        lambda: amp.delete_logging_configuration(workspaceId=workspace_id),
        lambda: amp.describe_logging_configuration(workspaceId=workspace_id), "logging configuration",
    ))
    logging_state = _wait_for(
        lambda: amp.describe_logging_configuration(workspaceId=workspace_id)[
            "loggingConfiguration"]["status"]["statusCode"],
        lambda s: s in ("ACTIVE", "CREATION_FAILED"), "logging configuration settled",
        _budget(ctx, _SETUP_BUDGET_S),
    )
    assert logging_state == "ACTIVE", f"logging configuration ended {logging_state!r}, expected 'ACTIVE'"

    namespace = ctx.unique_name("sim2real-xsvc-ns-")
    group, quiet, failing = "sim2real_level_group", "sim2real_quiet_rule", "sim2real_loud_rule"

    def _settle_namespace(what: str) -> None:
        state = _wait_for(
            lambda: amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=namespace)[
                "ruleGroupsNamespace"]["status"]["statusCode"],
            lambda s: s in ("ACTIVE", "CREATION_FAILED", "UPDATE_FAILED"), what,
            _budget(ctx, _SETUP_BUDGET_S),
        )
        assert state == "ACTIVE", f"rule groups namespace ended {state!r} after {what}"

    amp.create_rule_groups_namespace(
        workspaceId=workspace_id, name=namespace,
        data=_rules_yaml(group, quiet, failing, _SUCCEEDING_EXPR), tags=marker,
    )
    ctx.on_cleanup(lambda: _delete_and_wait(
        lambda: amp.delete_rule_groups_namespace(workspaceId=workspace_id, name=namespace),
        lambda: amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=namespace),
        "rule groups namespace",
    ))
    _settle_namespace("create")

    # Both rules run in every evaluation of the group, so two logged failures of the loud rule
    # span two evaluations in which the quiet rule also ran.
    _wait_for(
        lambda: [e for e in _ruler_events(logs, log_group) if _names(e) == failing],
        lambda found: len(found) >= 2, "two logged evaluations of the failing rule",
        _budget(ctx, _DELIVERY_BUDGET_S),
    )
    events = _ruler_events(logs, log_group)
    levels = sorted({e.get("message", {}).get("level") for e in events if isinstance(e.get("message"), dict)})
    assert set(levels) <= {"ERROR", "WARN"}, f"logged levels were {levels!r}, expected only ERROR or WARN"
    quiet_seen = [e for e in events if _names(e) == quiet or f"name={quiet}," in json.dumps(e)]
    assert quiet_seen == [], f"the cleanly evaluating rule was logged: {quiet_seen[:2]!r}"

    amp.put_rule_groups_namespace(
        workspaceId=workspace_id, name=namespace,
        data=_rules_yaml(group, quiet, failing, _FAILING_EXPR),
    )
    _settle_namespace("update")
    now_failing = _wait_for(
        lambda: [e for e in _ruler_events(logs, log_group) if _names(e) == quiet],
        bool, "a logged failure of the changed rule", _budget(ctx, _DELIVERY_BUDGET_S),
    )
    level = now_failing[0]["message"].get("level")
    assert level == "ERROR", f"the changed rule's failure was logged at {level!r}, expected 'ERROR'"
    assert now_failing[0].get("component") == "ruler", (
        f"the changed rule's event component is {now_failing[0].get('component')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
