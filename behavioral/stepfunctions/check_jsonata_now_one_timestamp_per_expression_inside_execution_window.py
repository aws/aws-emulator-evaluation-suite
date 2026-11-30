"""jsonata-now-one-timestamp-per-expression-inside-execution-window."""
from __future__ import annotations

import datetime as dt
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-now-one-timestamp-per-expression-inside-execution-window"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ISO_MS_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")

# Every $now() call in one expression evaluation answers the same instant, so the picture and
# timezone forms below are exact reformattings of the bare call.
_EXPR = (
    "{% ( $t := $now(); {"
    " 'bare': $t,"
    " 'second': $now(),"
    " 'day': $now('[Y0001]-[M01]-[D01]'),"
    " 'shifted': $now('[Y0001]-[M01]-[D01] [H01]:[m01]:[s01]', '+0530'),"
    " 'millis': $toMillis($t)"
    " } ) %}"
)

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Stamp",
    "States": {"Stamp": {"Type": "Pass", "Output": _EXPR, "End": True}},
}


def _gone_ok(fn, code):
    """Teardown calling ``fn``; raises on anything but the resource's own ``code``."""

    def teardown() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return teardown


def _role_for_states(ctx, iam):
    name = ctx.unique_name("sim2real-sfn-now-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _create(ctx, sfn, role_arn):
    """Create the machine; a role this new may not be assumable for a few seconds."""
    name = ctx.unique_name("sim2real-sfn-now-")
    attempt = 0
    while True:
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(_DEFINITION),
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            attempt += 1
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt >= 10:
                raise
            time.sleep(min(1.5 * attempt, 12))
            continue
        ctx.on_cleanup(_gone_ok(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                "StateMachineDoesNotExist"))
        return arn


def _run_to_end(ctx, sfn, machine):
    exec_arn = sfn.start_execution(stateMachineArn=machine, input="{}")["executionArn"]
    limit = max(20.0, min(120.0, (ctx.time_left() or 200.0) - 90.0))
    stop_at = time.monotonic() + limit
    while True:
        out = sfn.describe_execution(executionArn=exec_arn)
        if out["status"] != "RUNNING":
            return out
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution did not finish within {limit:.0f}s")
        time.sleep(1)


def _remove(ctx, sfn, machine):
    """Delete the machine, then poll until DescribeStateMachine refuses it."""
    sfn.delete_state_machine(stateMachineArn=machine)
    limit = max(30.0, min(300.0, (ctx.time_left() or 300.0) - 30.0))
    stop_at = time.monotonic() + limit
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=machine)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > stop_at:
            raise AssertionError(f"state machine still describable {limit:.0f}s after delete")
        time.sleep(2)


def _stamp(ctx, sfn, machine):
    """Run one execution to SUCCEEDED and grade its $now() output; return the instant."""
    desc = _run_to_end(ctx, sfn, machine)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    bare = out["bare"]
    assert isinstance(bare, str) and _ISO_MS_Z.match(bare), (
        f"$now() gave {bare!r}, not YYYY-MM-DDTHH:MM:SS.mmmZ"
    )
    assert out["second"] == bare, (
        f"two $now() calls in one expression differ: {bare!r} vs {out['second']!r}"
    )

    instant = dt.datetime.strptime(bare, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=dt.timezone.utc)
    assert out["day"] == instant.strftime("%Y-%m-%d"), (
        f"$now with a date picture gave {out['day']!r} for instant {bare!r}"
    )
    plus_530 = instant.astimezone(dt.timezone(dt.timedelta(hours=5, minutes=30)))
    assert out["shifted"] == plus_530.strftime("%Y-%m-%d %H:%M:%S"), (
        f"$now with picture and +0530 gave {out['shifted']!r} for instant {bare!r}"
    )
    assert out["millis"] == int(instant.timestamp() * 1000 + 0.5), (
        f"$toMillis of {bare!r} gave {out['millis']!r}"
    )

    # The clock is the service's; allow a few seconds of skew against the execution's own bounds.
    slack = dt.timedelta(seconds=5)
    began, ended = desc["startDate"], desc["stopDate"]
    assert began - slack <= instant <= ended + slack, (
        f"$now() {bare!r} is not within seconds of the execution's start {began.isoformat()} "
        f"and stop {ended.isoformat()}"
    )
    return desc, instant


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$now() yields an ISO 8601 UTC millisecond timestamp, the same for every call in one
    expression, within seconds of its execution and later in a later execution; its picture and
    timezone arguments reformat that same instant.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _create(ctx, sfn, _role_for_states(ctx, ctx.client("iam")))

    first_desc, first = _stamp(ctx, sfn, machine)
    later_desc, later = _stamp(ctx, sfn, machine)
    assert later_desc["startDate"] > first_desc["stopDate"], (
        "the second execution did not start after the first one stopped"
    )
    assert later > first, (
        f"an execution started after another stopped gave $now() {later.isoformat()}, "
        f"not later than {first.isoformat()}"
    )

    gone = _remove(ctx, sfn, machine)
    code, message = gone
    assert (
        code == "StateMachineDoesNotExist"
        and message.startswith("State Machine Does Not Exist: '")
        and message.endswith(f":{machine.rsplit(':', 1)[-1]}'")
    ), (
        f"after delete, DescribeStateMachine answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
