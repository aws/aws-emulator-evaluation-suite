"""modify-scheduled-action-rejects-sub-hourly-schedule."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-scheduled-action-rejects-sub-hourly-schedule"
GROUP = "scheduling"
SERVICES = ["redshift", "iam"]

ORIGINAL = "cron(10 4 ? * TUE *)"
EVERY_HALF_HOUR = "cron(0/30 * * * ? *)"
EVERY_HOUR = "cron(20 * * * ? *)"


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


def _refusal(fn):
    """(code, message) of the refusal; an accepted call fails the check with what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _retry_new_role(fn):
    """Bounded retry of the refusal a freshly created role's trust can produce at first use."""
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


def _schedule_of(rs, action: str) -> str:
    found = rs.describe_scheduled_actions(ScheduledActionName=action)["ScheduledActions"]
    assert len(found) == 1, f"DescribeScheduledActions by name returned {len(found)} actions"
    return found[0]["Schedule"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyScheduledAction refuses a cron firing every 30 minutes, since invocations must be an
    hour apart, and keeps the stored schedule; the hourly neighbour is then accepted.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_ScheduledAction.html
    """
    rs = ctx.client("redshift")
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]

    role = ctx.unique_name("sim2real-rs-sched-hour-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.redshift.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "redshift:PauseCluster",
        "Resource": f"arn:aws:redshift:{ctx.region}:{account}:cluster:sim2real-*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="pause", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="pause"),
                             "NoSuchEntity"))

    action = ctx.unique_name("sim2real-rs-sched-hour-")
    cluster = ctx.unique_name("sim2real-rs-sched-hour-cl-")
    # The window opens weeks ahead so no invocation happens while the action exists.
    start = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) + datetime.timedelta(days=30)
    ctx.on_cleanup(_teardown(lambda: rs.delete_scheduled_action(ScheduledActionName=action),
                             "ScheduledActionNotFound"))
    _retry_new_role(lambda: rs.create_scheduled_action(
        ScheduledActionName=action,
        TargetAction={"PauseCluster": {"ClusterIdentifier": cluster}},
        Schedule=ORIGINAL,
        IamRole=role_arn,
        StartTime=start,
        Enable=False,
    ))

    code, message = _refusal(lambda: rs.modify_scheduled_action(
        ScheduledActionName=action, Schedule=EVERY_HALF_HOUR))
    assert code == "InvalidSchedule", f"a 30-minute cron was refused with {code!r}: {message!r}"
    expected = "The time interval between schedule times must be at least one hour."
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    kept = _schedule_of(rs, action)
    assert kept == ORIGINAL, f"after the refusal the action's schedule is {kept!r}, expected {ORIGINAL!r}"

    accepted = rs.modify_scheduled_action(ScheduledActionName=action, Schedule=EVERY_HOUR)
    assert accepted["Schedule"] == EVERY_HOUR, f"the hourly cron came back as {accepted['Schedule']!r}"
    now_stored = _schedule_of(rs, action)
    assert now_stored == EVERY_HOUR, f"the stored schedule is {now_stored!r}, expected {EVERY_HOUR!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
