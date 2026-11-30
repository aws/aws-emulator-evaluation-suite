"""update-logging-configuration-moves-ruler-events-to-the-new-log-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-logging-configuration-moves-ruler-events-to-the-new-log-group"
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


def _rule_events(logs, log_group: str, record: str) -> list[tuple[int, dict]]:
    """``(timestamp, event)`` for each event in the group that names ``record``, oldest first."""
    found = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=log_group):
        for raw in page["events"]:
            try:
                event = json.loads(raw["message"])
            except json.JSONDecodeError:
                continue  # a plain-text line names no rule
            if not isinstance(event, dict):
                continue
            message = event.get("message")
            if isinstance(message, dict) and message.get("name") == record:
                found.append((raw["timestamp"], event))
    return sorted(found, key=lambda pair: pair[0])


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/prometheus/latest/userguide/AMP-Ruler.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """Repointing a workspace's logging configuration moves Ruler events to the new log group: the
    old group receives none evaluated after the new one starts, and repointing back resumes it.

    Reference: https://docs.aws.amazon.com/prometheus/latest/userguide/CW-logs.html
    """
    amp = ctx.client("amp")
    logs = ctx.client("logs")
    marker = {"sim2real": CHECK}

    groups = {}
    for side in ("first", "second"):
        name = "/aws/vendedlogs/" + ctx.unique_name(f"sim2real-xsvc-amp-{side}-")
        logs.create_log_group(logGroupName=name, tags=marker)
        ctx.on_cleanup(_teardown(lambda n=name: logs.delete_log_group(logGroupName=n),
                                 "ResourceNotFoundException"))
        arn = [g["arn"] for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
               if g["logGroupName"] == name]
        assert len(arn) == 1, f"DescribeLogGroups returned {len(arn)} groups named {name!r}"
        groups[side] = (name, arn[0])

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

    def _point_at(side: str, change) -> None:
        change(workspaceId=workspace_id, logGroupArn=groups[side][1])
        state = _wait_for(
            lambda: amp.describe_logging_configuration(workspaceId=workspace_id)[
                "loggingConfiguration"]["status"]["statusCode"],
            lambda s: s in ("ACTIVE", "CREATION_FAILED", "UPDATE_FAILED"),
            f"logging configuration on the {side} group", _budget(ctx, _SETUP_BUDGET_S),
        )
        assert state == "ACTIVE", f"logging configuration on the {side} group ended {state!r}"

    _point_at("first", amp.create_logging_configuration)
    ctx.on_cleanup(lambda: _delete_and_wait(
        lambda: amp.delete_logging_configuration(workspaceId=workspace_id),
        lambda: amp.describe_logging_configuration(workspaceId=workspace_id), "logging configuration",
    ))

    namespace = ctx.unique_name("sim2real-xsvc-ns-")
    rule_group, record = "sim2real_moving_group", "sim2real_moving_join"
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

    first_name, second_name = groups["first"][0], groups["second"][0]
    _wait_for(lambda: _rule_events(logs, first_name, record), bool,
              "a ruler event in the first group", _budget(ctx, _DELIVERY_BUDGET_S))

    _point_at("second", amp.update_logging_configuration)
    # Three evaluations logged to the second group; the old group must hold nothing stamped
    # after the second of them, by which time every earlier evaluation has been delivered.
    moved = _wait_for(lambda: _rule_events(logs, second_name, record), lambda e: len(e) >= 3,
                      "three ruler events in the second group", _budget(ctx, _DELIVERY_BUDGET_S))
    cutoff = moved[1][0]
    stale = [e for ts, e in _rule_events(logs, first_name, record) if ts > cutoff]
    assert stale == [], f"{len(stale)} event(s) still reached the first group after the move: {stale[:1]!r}"
    assert all(e.get("workspaceId") == workspace_id for _, e in moved), (
        "an event in the second group names another workspace"
    )

    _point_at("first", amp.update_logging_configuration)
    resumed = _wait_for(
        lambda: [e for ts, e in _rule_events(logs, first_name, record) if ts > moved[-1][0]],
        bool, "a ruler event back in the first group", _budget(ctx, _DELIVERY_BUDGET_S),
    )
    levels = sorted({(e.get("component"), e["message"].get("level")) for e in resumed})
    assert levels == [("ruler", "ERROR")], f"resumed events carry (component, level) {levels!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
