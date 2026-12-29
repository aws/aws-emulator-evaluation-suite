"""async-express-start-returns-before-its-run-reads-a-tag-set-afterwards."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "async-express-start-returns-before-its-run-reads-a-tag-set-afterwards"
GROUP = "express-async-start"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_PASS_DEFINITION = json.dumps({"StartAt": "Keep", "States": {"Keep": {"Type": "Pass", "End": True}}})
# A new execution role can take a minute to become assumable; the retry spans that window.
_RETRY = [{
    "ErrorEquals": ["States.ALL"], "IntervalSeconds": 2, "MaxAttempts": 10,
    "BackoffRate": 1.5, "MaxDelaySeconds": 12,
}]


def _gated_definition(target_arn: str) -> str:
    """Poll the target's tags until a 'release' tag shows, then start the target with its value."""
    return json.dumps({
        "QueryLanguage": "JSONata",
        "StartAt": "Init",
        "States": {
            "Init": {"Type": "Pass", "Assign": {"polls": 0}, "Next": "ReadTags"},
            "ReadTags": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:sfn:listTagsForResource",
                "Arguments": {"ResourceArn": target_arn},
                "Assign": {"keys": "{% $states.result.Tags.Key %}", "found": "{% $states.result.Tags %}"},
                "Retry": _RETRY,
                "Next": "Released",
            },
            "Released": {
                "Type": "Choice",
                "Choices": [{"Condition": "{% 'release' in $keys %}", "Next": "Record"}],
                "Default": "Count",
            },
            "Count": {"Type": "Pass", "Assign": {"polls": "{% $polls + 1 %}"}, "Next": "GiveUp"},
            "GiveUp": {
                "Type": "Choice",
                "Choices": [{"Condition": "{% $polls >= 90 %}", "Next": "NeverReleased"}],
                "Default": "Pause",
            },
            "Pause": {"Type": "Wait", "Seconds": 1, "Next": "ReadTags"},
            "Record": {
                "Type": "Task",
                "Resource": "arn:aws:states:::states:startExecution",
                "Arguments": {
                    "StateMachineArn": target_arn,
                    # A fixed name keeps a repeated attempt of this at-least-once run to one record.
                    "Name": "released",
                    "Input": {
                        "release": "{% $found[Key='release'].Value %}",
                        "launchedBy": "{% $states.context.Execution.Id %}",
                    },
                },
                "Retry": _RETRY,
                "End": True,
            },
            "NeverReleased": {"Type": "Fail", "Error": "NeverReleased", "Cause": "no release tag"},
        },
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _gone(sfn, arn: str) -> bool:
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return True
        raise
    return False


def _drop_machines(sfn, arns: list, deadline_s: float) -> None:
    """Delete every machine, then wait until none describes, so the role outlives their runs."""
    for arn in arns:
        sfn.delete_state_machine(stateMachineArn=arn)
    end = time.monotonic() + deadline_s
    while True:
        left = [a for a in arns if not _gone(sfn, a)]
        if not left:
            return
        if time.monotonic() > end:
            raise AssertionError(f"{len(left)} state machine(s) still describable {deadline_s}s after delete")
        time.sleep(2)


def _create_machine(sfn, **kwargs) -> str:
    """CreateStateMachine, retried while the new role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(**kwargs)["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _poll(read, done, budget_s: float, what: str):
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _executions(sfn, machine_arn: str) -> dict:
    """Name to execution ARN for every execution of the machine."""
    runs = {}
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn):
        runs.update((e["name"], e["executionArn"]) for e in page["executions"])
    return runs


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartExecution on an EXPRESS machine returns before the run completes: the run finishes
    only after reading a tag the caller writes once the call has returned, and passes its value on.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/choosing-workflow-type.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    left = ctx.time_left()
    budget = 240.0 if left is None else max(30.0, min(240.0, left - 90.0))

    target_name = ctx.unique_name("sim2real-sfn-exgate-rec-")
    gated_name = ctx.unique_name("sim2real-sfn-exgate-run-")
    role_name = ctx.unique_name("sim2real-sfn-exgate-")
    target_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{target_name}"

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="gate",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["states:ListTagsForResource", "states:StartExecution"],
             "Resource": target_arn},
        ]}),
    )

    made_target = _create_machine(
        sfn, name=target_name, definition=_PASS_DEFINITION, roleArn=role_arn, type="STANDARD",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_machines(sfn, [made_target], 200.0),
                             "StateMachineDoesNotExist"))
    assert made_target == target_arn, f"target ARN was {made_target!r}, expected {target_arn!r}"

    gated_arn = _create_machine(
        sfn, name=gated_name, definition=_gated_definition(target_arn), roleArn=role_arn,
        type="EXPRESS", tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_machines(sfn, [gated_arn, made_target], 240.0),
                             "StateMachineDoesNotExist"))

    started = sfn.start_execution(stateMachineArn=gated_arn, input="{}")
    express_arn = started["executionArn"]
    express_prefix = f"arn:aws:states:{ctx.region}:{ctx.account}:express:{gated_name}:"
    assert express_arn.startswith(express_prefix), (
        f"async EXPRESS start returned {express_arn!r}, not an ARN under {express_prefix!r}"
    )
    returned = sorted(k for k in started if k != "ResponseMetadata")
    assert returned == ["executionArn", "startDate"], (
        f"async EXPRESS StartExecution returned members {returned!r}, not just the ARN and start date"
    )

    # The run cannot have reached its Record state yet: the tag it waits for does not exist.
    before = _executions(sfn, target_arn)
    assert before == {}, f"the target already had executions before the release tag: {before!r}"

    release = ctx.unique_name("rel-")
    sfn.tag_resource(resourceArn=target_arn, tags=[{"key": "release", "value": release}])

    runs = _poll(lambda: _executions(sfn, target_arn), bool, budget,
                 "an execution of the target started by the EXPRESS run")
    assert sorted(runs) == ["released"], f"the target's executions are named {sorted(runs)!r}"
    record = _poll(lambda: sfn.describe_execution(executionArn=runs["released"]),
                   lambda d: d["status"] != "RUNNING", budget, "the target execution ending")
    assert record["status"] == "SUCCEEDED", f"target execution ended {record['status']!r}"
    got = json.loads(record["input"])
    assert got == {"release": release, "launchedBy": express_arn}, (
        f"the target was started with {got!r}; expected the tag value written after StartExecution "
        f"returned and the EXPRESS execution ARN that call returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
