"""scheduled-action-create-members-round-trip-through-describe."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduled-action-create-members-round-trip-through-describe"
GROUP = "scheduled-action"
SERVICES = ["redshift"]

# Daily at 03:15 UTC.
_HOUR, _MINUTE = 3, 15
_SCHEDULE = f"cron({_MINUTE} {_HOUR} * * ? *)"
_WINDOW_DAYS = 4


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


def _create_once_role_is_visible(fn):
    """A new role can be refused as not delegating to the scheduler until IAM propagates it."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            transient = err["Code"] == "InvalidParameterValue" and "must delegate access" in err.get(
                "Message", ""
            )
            if not transient or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _own_action_names(rs, **filters) -> list[str]:
    names: list[str] = []
    marker = None
    while True:
        kwargs = dict(filters)
        if marker:
            kwargs["Marker"] = marker
        page = rs.describe_scheduled_actions(**kwargs)
        names.extend(a["ScheduledActionName"] for a in page["ScheduledActions"])
        marker = page.get("Marker")
        if not marker:
            return names


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A scheduled action reads back every member its create set, lists as next invocations its
    cron times inside the start and end window, and is found only under its own action type.
    """
    rs = ctx.client("redshift")
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-rs-sched-role-")
    action_name = ctx.unique_name("sim2real-rs-sched-act-")
    cluster_id = ctx.unique_name("sim2real-rs-sched-target-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.redshift.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_arn = role["Arn"]
    partition = role_arn.split(":")[1]
    cluster_arn = f"arn:{partition}:redshift:{ctx.region}:{ctx.account}:cluster:{cluster_id}"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="resize-own-cluster",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["redshift:ResizeCluster"],
                "Resource": cluster_arn,
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="resize-own-cluster"),
        "NoSuchEntity",
    ))

    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    start = today + timedelta(days=2)
    end = start + timedelta(days=_WINDOW_DAYS)
    target = {
        "ResizeCluster": {
            "ClusterIdentifier": cluster_id,
            "ClusterType": "multi-node",
            "NodeType": "ra3.large",
            "NumberOfNodes": 2,
            "Classic": False,
        }
    }
    description = "resize ahead of a reporting week"

    created = _create_once_role_is_visible(lambda: rs.create_scheduled_action(
        ScheduledActionName=action_name,
        TargetAction=target,
        Schedule=_SCHEDULE,
        IamRole=role_arn,
        ScheduledActionDescription=description,
        StartTime=start,
        EndTime=end,
        Enable=True,
    ))
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_scheduled_action(ScheduledActionName=action_name),
        "ScheduledActionNotFound",
    ))
    assert created["ScheduledActionName"] == action_name, "create echoed another action name"

    expected_next = [start + timedelta(days=d, hours=_HOUR, minutes=_MINUTE) for d in range(_WINDOW_DAYS)]

    listed = rs.describe_scheduled_actions(ScheduledActionName=action_name)["ScheduledActions"]
    assert len(listed) == 1, f"describe by name returned {len(listed)} actions"
    got = listed[0]
    checks = {
        "ScheduledActionName": (got["ScheduledActionName"], action_name),
        "TargetAction": (got["TargetAction"], target),
        "Schedule": (got["Schedule"], _SCHEDULE),
        "IamRole": (got["IamRole"], role_arn),
        "ScheduledActionDescription": (got.get("ScheduledActionDescription"), description),
        "StartTime": (got.get("StartTime"), start),
        "EndTime": (got.get("EndTime"), end),
        "State": (got.get("State"), "ACTIVE"),
    }
    drift = {k: v for k, v in checks.items() if v[0] != v[1]}
    assert not drift, f"members read back differently from the create (got, sent): {drift!r}"

    next_times = sorted(got["NextInvocations"])
    assert next_times == expected_next, (
        f"next invocations were {[t.isoformat() for t in next_times]!r}; expected every "
        f"{_SCHEDULE} time from the start to the end, {[t.isoformat() for t in expected_next]!r}"
    )

    by_cluster = [{"Name": "cluster-identifier", "Values": [cluster_id]}]
    resize = _own_action_names(rs, TargetActionType="ResizeCluster", Filters=by_cluster)
    assert action_name in resize, (
        f"filtering on ResizeCluster and the target cluster returned {len(resize)} action(s) "
        "without the created one"
    )
    pause = _own_action_names(rs, TargetActionType="PauseCluster", Filters=by_cluster)
    assert action_name not in pause, "a ResizeCluster action was listed under PauseCluster"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
