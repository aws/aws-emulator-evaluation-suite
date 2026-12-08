"""scheduled-action-role-not-trusting-scheduler-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduled-action-role-not-trusting-scheduler-rejected"
GROUP = "scheduled-action"
SERVICES = ["redshift"]

_SCHEDULE = "cron(45 2 * * ? *)"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _masked(message: str, sent: str, mark: str) -> str:
    """The message with the run-specific value it echoes replaced by ``mark``."""
    return message.replace(sent, mark)


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": service},
            "Action": "sts:AssumeRole",
        }],
    })


def _until_role_accepted(fn):
    """IAM exposes no condition for a trust policy taking effect; retry its refusal, bounded."""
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


def _make_role(ctx, iam, service: str) -> str:
    name = ctx.unique_name("sim2real-rs-satrust-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust(service),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        "CreateRole returned an ARN that does not name the role in this account"
    )
    return arn


def _create(rs, name: str, role_arn: str, cluster_id: str):
    return rs.create_scheduled_action(
        ScheduledActionName=name,
        TargetAction={"PauseCluster": {"ClusterIdentifier": cluster_id}},
        Schedule=_SCHEDULE,
        IamRole=role_arn,
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateScheduledAction refuses a role whose trust policy names another service principal, and
    the identical call succeeds once that role's trust policy delegates to the Redshift scheduler.
    """
    rs = ctx.client("redshift")
    iam = ctx.client("iam")
    cluster_id = ctx.unique_name("sim2real-rs-satrust-target-")
    control_name = ctx.unique_name("sim2real-rs-satrust-ok-")
    action_name = ctx.unique_name("sim2real-rs-satrust-act-")

    trusted_arn = _make_role(ctx, iam, "scheduler.redshift.amazonaws.com")
    other_arn = _make_role(ctx, iam, "lambda.amazonaws.com")
    other_role = other_arn.rsplit("/", 1)[1]

    control = _until_role_accepted(lambda: _create(rs, control_name, trusted_arn, cluster_id))
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_scheduled_action(ScheduledActionName=control_name),
        "ScheduledActionNotFound",
    ))
    assert control["IamRole"] == trusted_arn and control["State"] == "ACTIVE", (
        f"the control action came back with role match {control['IamRole'] == trusted_arn} "
        f"and State {control.get('State')!r}"
    )

    ctx.on_cleanup(_teardown(
        lambda: rs.delete_scheduled_action(ScheduledActionName=action_name),
        "ScheduledActionNotFound",
    ))
    code, message = _refusal(lambda: _create(rs, action_name, other_arn, cluster_id))
    got = (code, _masked(message, other_arn, "<role>"))
    want = (
        "InvalidParameterValue",
        "The IAM role <role> is not valid. The IAM role must delegate access to Amazon "
        "Redshift scheduler.",
    )
    assert got == want, f"a role trusting another service was answered {got!r}, expected {want!r}"

    code, message = _refusal(lambda: rs.describe_scheduled_actions(ScheduledActionName=action_name))
    missing = (code, _masked(message, action_name, "<name>"))
    gone = ("ScheduledActionNotFound", "The scheduled action <name> was not found.")
    assert missing == gone, f"reading the refused action answered {missing!r}, expected {gone!r}"

    iam.update_assume_role_policy(
        RoleName=other_role, PolicyDocument=_trust("scheduler.redshift.amazonaws.com")
    )
    accepted = _until_role_accepted(lambda: _create(rs, action_name, other_arn, cluster_id))
    assert accepted["ScheduledActionName"] == action_name, "the retried create named another action"
    listed = rs.describe_scheduled_actions(ScheduledActionName=action_name)["ScheduledActions"]
    assert [a["IamRole"] for a in listed] == [other_arn], (
        f"after the trust fix describe listed {len(listed)} action(s) with the role "
        f"{'matching' if listed and listed[0]['IamRole'] == other_arn else 'not matching'}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
