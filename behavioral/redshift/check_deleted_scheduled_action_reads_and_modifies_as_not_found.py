"""deleted-scheduled-action-reads-and-modifies-as-not-found."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-scheduled-action-reads-and-modifies-as-not-found"
GROUP = "scheduling"
SERVICES = ["redshift", "iam"]

_FIRST_SCHEDULE = "cron(15 4 ? * SUN *)"
_SECOND_SCHEDULE = "cron(45 6 ? * SAT *)"


def _refusal(call):
    """(code, message) of the ClientError ``call()`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _masked(refusal, name):
    """The (code, message) pair with the run-specific ``name`` in the message shown as ``<name>``."""
    code, message = refusal
    return code, (message or "").replace(name, "<name>")


def _gone_ok(delete, *gone_codes):
    """A cleanup that runs ``delete()`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _first_use_of_role(create):
    """Retry ``create()`` while a new role's trust has not yet reached the Redshift scheduler."""
    pause = 2.0
    for attempt in range(8):
        try:
            return create()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable: the retry loop always returns or raises")


def _names_for_cluster(rs, cluster_id):
    pages = rs.get_paginator("describe_scheduled_actions").paginate(
        Filters=[{"Name": "cluster-identifier", "Values": [cluster_id]}]
    )
    return sorted(a["ScheduledActionName"] for page in pages for a in page["ScheduledActions"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a scheduled action is deleted, reading, modifying or deleting it by name is refused with
    ScheduledActionNotFound, a cluster-filtered listing drops it, and the name is free for a new one.
    """
    rs = ctx.client("redshift")
    iam = ctx.client("iam")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller_arn.split(":")[1]

    cluster_id = ctx.unique_name("sim2real-sa-gone-cl-")
    role_name = ctx.unique_name("sim2real-sa-gone-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.redshift.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn.startswith(f"arn:{partition}:iam::{ctx.account}:role/"), (
        f"CreateRole returned an ARN of unexpected shape for this account: {role_arn.split(':')[:5]!r}"
    )

    permissions = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["redshift:PauseCluster", "redshift:ResumeCluster"],
            "Resource": f"arn:{partition}:redshift:{ctx.region}:{ctx.account}:cluster:{cluster_id}",
        }],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="pause-resume-own-cluster", PolicyDocument=json.dumps(permissions)
    )
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="pause-resume-own-cluster"),
        "NoSuchEntity",
    ))

    action = ctx.unique_name("sim2real-sa-gone-")
    created = _first_use_of_role(lambda: rs.create_scheduled_action(
        ScheduledActionName=action,
        TargetAction={"PauseCluster": {"ClusterIdentifier": cluster_id}},
        Schedule=_FIRST_SCHEDULE,
        IamRole=role_arn,
        Enable=False,
    ))
    ctx.on_cleanup(_gone_ok(
        lambda name=action: rs.delete_scheduled_action(ScheduledActionName=name),
        "ScheduledActionNotFound",
    ))
    assert created["ScheduledActionName"] == action, f"create echoed name {created['ScheduledActionName']!r}"
    assert created["State"] == "DISABLED", f"an action created with Enable=False is {created['State']!r}"

    live = rs.describe_scheduled_actions(ScheduledActionName=action)["ScheduledActions"]
    assert [a["Schedule"] for a in live] == [_FIRST_SCHEDULE], (
        f"before the delete a read by name returned schedules {[a.get('Schedule') for a in live]!r}"
    )
    assert _names_for_cluster(rs, cluster_id) == [action], (
        f"the cluster-filtered listing held {_names_for_cluster(rs, cluster_id)!r} before the delete"
    )

    rs.delete_scheduled_action(ScheduledActionName=action)

    not_found = ("ScheduledActionNotFound", "The scheduled action <name> was not found.")
    got = _masked(_refusal(lambda: rs.describe_scheduled_actions(ScheduledActionName=action)), action)
    assert got == not_found, f"reading the deleted action by name gave {got!r}, expected {not_found!r}"

    listed = _names_for_cluster(rs, cluster_id)
    assert listed == [], f"the cluster-filtered listing still names {listed!r} after the delete"

    got = _masked(
        _refusal(lambda: rs.modify_scheduled_action(ScheduledActionName=action, Schedule=_SECOND_SCHEDULE)),
        action,
    )
    assert got == not_found, f"modifying the deleted action gave {got!r}, expected {not_found!r}"

    got = _masked(_refusal(lambda: rs.delete_scheduled_action(ScheduledActionName=action)), action)
    assert got == not_found, f"deleting the action a second time gave {got!r}, expected {not_found!r}"

    # The refused modify must not have resurrected the action: the name is free for a new one.
    reborn = rs.create_scheduled_action(
        ScheduledActionName=action,
        TargetAction={"ResumeCluster": {"ClusterIdentifier": cluster_id}},
        Schedule=_SECOND_SCHEDULE,
        IamRole=role_arn,
        Enable=False,
    )
    assert reborn["Schedule"] == _SECOND_SCHEDULE, f"re-created action has schedule {reborn['Schedule']!r}"
    again = rs.describe_scheduled_actions(ScheduledActionName=action)["ScheduledActions"]
    assert len(again) == 1, f"a read by the reused name returned {len(again)} actions"
    assert again[0]["Schedule"] == _SECOND_SCHEDULE, (
        f"the reused name reads schedule {again[0]['Schedule']!r}, expected {_SECOND_SCHEDULE!r}"
    )
    assert list(again[0]["TargetAction"]) == ["ResumeCluster"], (
        f"the reused name carries target {sorted(again[0]['TargetAction'])!r}, not the new ResumeCluster"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
