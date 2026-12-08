"""modify-scheduled-action-retargets-and-disables."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-scheduled-action-retargets-and-disables"
GROUP = "scheduling"
SERVICES = ["redshift", "iam"]

FIRST_SCHEDULE = "cron(0 6 ? * SUN *)"
NEW_SCHEDULE = "cron(45 21 ? * WED *)"


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if _code(exc) in not_found:
                return
            raise

    return run_undo


def _first_use_of_role(fn):
    """A new role's trust can take seconds to be honoured; retry that refusal a bounded number of times."""
    delay = 1.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if _code(exc) != "InvalidParameterValue" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _make_role(ctx, iam, account: str) -> str:
    name = ctx.unique_name("sim2real-rs-sched-mod-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.redshift.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["redshift:PauseCluster", "redshift:ResumeCluster"],
        "Resource": f"arn:aws:redshift:{ctx.region}:{account}:cluster:sim2real-*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="pause-resume", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="pause-resume"), "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyScheduledAction replaces the schedule, target action, description and window and
    disables the action; the answer and a later DescribeScheduledActions both carry the new values.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_ModifyScheduledAction.html
    """
    rs = ctx.client("redshift")
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]
    role_arn = _make_role(ctx, iam, account)

    action = ctx.unique_name("sim2real-rs-sched-mod-")
    first_target = ctx.unique_name("sim2real-rs-sched-tgt-")
    target = ctx.unique_name("sim2real-rs-sched-tgt-")
    # The window starts weeks ahead so the action never runs while it exists.
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    first_start, first_end = now + datetime.timedelta(days=30), now + datetime.timedelta(days=60)
    new_start, new_end = now + datetime.timedelta(days=40), now + datetime.timedelta(days=50)

    ctx.on_cleanup(_teardown(lambda: rs.delete_scheduled_action(ScheduledActionName=action),
                             "ScheduledActionNotFound"))
    created = _first_use_of_role(lambda: rs.create_scheduled_action(
        ScheduledActionName=action,
        TargetAction={"PauseCluster": {"ClusterIdentifier": first_target}},
        Schedule=FIRST_SCHEDULE,
        IamRole=role_arn,
        ScheduledActionDescription="pause on sunday mornings",
        StartTime=first_start,
        EndTime=first_end,
    ))
    assert created["State"] == "ACTIVE", f"a new scheduled action is in state {created['State']!r}"

    modified = rs.modify_scheduled_action(
        ScheduledActionName=action,
        TargetAction={"ResumeCluster": {"ClusterIdentifier": target}},
        Schedule=NEW_SCHEDULE,
        ScheduledActionDescription="resume on wednesday evenings",
        StartTime=new_start,
        EndTime=new_end,
        Enable=False,
    )
    want = {
        "ScheduledActionName": action,
        "TargetAction": {"ResumeCluster": {"ClusterIdentifier": target}},
        "Schedule": NEW_SCHEDULE,
        "IamRole": role_arn,
        "ScheduledActionDescription": "resume on wednesday evenings",
        "State": "DISABLED",
        "StartTime": new_start,
        "EndTime": new_end,
    }
    got = {k: modified.get(k) for k in want}
    assert got == want, f"ModifyScheduledAction answered {got!r}, expected {want!r}"

    listed = rs.describe_scheduled_actions(ScheduledActionName=action)["ScheduledActions"]
    assert len(listed) == 1, f"DescribeScheduledActions by name returned {len(listed)} actions"
    stored = {k: listed[0].get(k) for k in want}
    assert stored == want, f"DescribeScheduledActions holds {stored!r}, expected {want!r}"

    def names_for(cluster: str) -> list:
        found = rs.describe_scheduled_actions(
            Filters=[{"Name": "cluster-identifier", "Values": [cluster]}]
        )["ScheduledActions"]
        return [a["ScheduledActionName"] for a in found]

    by_new = names_for(target)
    assert by_new == [action], f"filtering by the new target cluster returned {by_new!r}"
    by_old = names_for(first_target)
    assert by_old == [], f"filtering by the replaced target cluster returned {by_old!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
