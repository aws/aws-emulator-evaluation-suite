"""ruler-evaluation-failure-is-logged-to-the-workspace-log-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ruler-evaluation-failure-is-logged-to-the-workspace-log-group"
GROUP = "vended-logs"
SERVICES = ["amp", "logs"]

_SETUP_BUDGET_S = 240
_DELIVERY_BUDGET_S = 480

# One-to-one matching on no labels against two series: the evaluation fails on every run,
# without any ingested sample.
_FAILING_EXPR = (
    'vector(1) + on() (label_replace(vector(1), "side", "a", "", "")'
    ' or label_replace(vector(1), "side", "b", "", ""))'
)


def _rules_yaml(group: str, record: str) -> bytes:
    return (
        "groups:\n"
        f"  - name: {group}\n"
        "    interval: 1m\n"
        "    rules:\n"
        f"      - record: {record}\n"
        f"        expr: '{_FAILING_EXPR}'\n"
    ).encode()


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
    return min(budget_s, max(left - 60, left / 2)) if left is not None else budget_s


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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A recording rule whose evaluation fails is logged by the Ruler to the workspace's log group,
    as an ERROR event naming the workspace, the ruler component and the rule, group and namespace.

    Reference: https://docs.aws.amazon.com/prometheus/latest/userguide/CW-logs.html
    Reference: https://docs.aws.amazon.com/prometheus/latest/userguide/Troubleshooting-rule-fail-error.html
    """
    amp = ctx.client("amp")
    logs = ctx.client("logs")
    marker = {"sim2real": CHECK}

    log_group = "/aws/vendedlogs/" + ctx.unique_name("sim2real-xsvc-amp-ruler-")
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
    rule_group = "sim2real_failing_group"
    record = "sim2real_failing_join"
    amp.create_rule_groups_namespace(
        workspaceId=workspace_id, name=namespace, data=_rules_yaml(rule_group, record), tags=marker
    )
    ctx.on_cleanup(lambda: _delete_and_wait(
        lambda: amp.delete_rule_groups_namespace(workspaceId=workspace_id, name=namespace),
        lambda: amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=namespace),
        "rule groups namespace",
    ))
    ns_state = _wait_for(
        lambda: amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=namespace)[
            "ruleGroupsNamespace"]["status"]["statusCode"],
        lambda s: s in ("ACTIVE", "CREATION_FAILED"), "rule groups namespace settled",
        _budget(ctx, _SETUP_BUDGET_S),
    )
    assert ns_state == "ACTIVE", f"rule groups namespace ended {ns_state!r}, expected 'ACTIVE'"

    def _for_rule(events):
        return [e for e in events if isinstance(e.get("message"), dict)
                and e["message"].get("name") == record]

    matching = _wait_for(
        lambda: _for_rule(_ruler_events(logs, log_group)), bool,
        "a ruler event for the failing rule", _budget(ctx, _DELIVERY_BUDGET_S),
    )
    event = matching[0]
    message = event["message"]
    assert event.get("workspaceId") == workspace_id, (
        f"event workspaceId is {event.get('workspaceId')!r}, expected the check's workspace"
    )
    assert event.get("component") == "ruler", f"event component is {event.get('component')!r}"
    assert message.get("level") == "ERROR", f"event level is {message.get('level')!r}, expected 'ERROR'"
    assert message.get("group") == rule_group, f"event group is {message.get('group')!r}"
    assert message.get("namespace") == namespace, (
        f"event namespace is {message.get('namespace')!r}, expected {namespace!r}"
    )
    prefix = f"Evaluating rule failed, name={record}, group={rule_group}, namespace={namespace}, err="
    log_line = message.get("log", "")
    assert log_line.startswith(prefix), f"log line {log_line[:300]!r} does not start {prefix!r}"
    assert "many-to-many matching not allowed" in log_line, (
        f"log line {log_line[:300]!r} does not carry the matching error the expression raises"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
