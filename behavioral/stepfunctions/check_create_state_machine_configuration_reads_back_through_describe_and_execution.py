"""create-state-machine-configuration-reads-back-through-describe-and-execution."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-state-machine-configuration-reads-back-through-describe-and-execution"
GROUP = "state-machines"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
         "Action": "sts:AssumeRole"}
    ],
}
_DELIVERY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery",
                "logs:DeleteLogDelivery", "logs:ListLogDeliveries", "logs:PutResourcePolicy",
                "logs:DescribeResourcePolicies", "logs:DescribeLogGroups",
                "logs:CreateLogStream", "logs:PutLogEvents",
                "xray:PutTraceSegments", "xray:PutTelemetryRecords",
                "xray:GetSamplingRules", "xray:GetSamplingTargets",
            ],
            "Resource": "*",
        }
    ],
}
# Deliberately unusual spacing: the definition must come back byte for byte as it was sent.
_DEFINITION = (
    '{"Comment":"read back",  "StartAt":"Shape",\n'
    ' "States":{"Shape":{"Type":"Pass","Parameters":{"doubled.$":"States.MathAdd($.n, $.n)",'
    '"tag":"fixed"},"End":true}}}'
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, name: str) -> None:
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="delivery")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=name)


def _reap_log_group(logs, name: str) -> None:
    """Delete the group until three reads in a row find it absent."""
    deadline = time.monotonic() + 40
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError("log group kept reappearing for 40 s after its delete")
            time.sleep(2)


def _delete_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it no longer describes (it stays DELETING a while)."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 240
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine still described 240 s after its delete")
        time.sleep(2)


def _create_machine(sfn, **kwargs) -> str:
    """CreateStateMachine, retried while the new role and its policy reach Step Functions."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(**kwargs)["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _members(out: dict) -> dict:
    return {k: out.get(k) for k in (
        "name", "definition", "roleArn", "loggingConfiguration", "tracingConfiguration",
        "encryptionConfiguration",
    )}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Every member CreateStateMachine set reads back unchanged from DescribeStateMachine, and an
    execution of the machine runs its definition and reports that same configuration.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-smcfg-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned role ARN {role_arn!r}"
    )
    iam.put_role_policy(RoleName=role_name, PolicyName="delivery",
                        PolicyDocument=json.dumps(_DELIVERY))

    group = ctx.unique_name("/aws/vendedlogs/states/sim2real-smcfg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"

    name = ctx.unique_name("sim2real-smcfg-")
    sent = {
        "name": name,
        "definition": _DEFINITION,
        "roleArn": role_arn,
        "loggingConfiguration": {
            "level": "ALL",
            "includeExecutionData": True,
            "destinations": [{"cloudWatchLogsLogGroup": {"logGroupArn": group_arn}}],
        },
        "tracingConfiguration": {"enabled": True},
        "encryptionConfiguration": {"type": "AWS_OWNED_KEY"},
    }
    arn = _create_machine(sfn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}], **sent)
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, arn), "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}",
        arn,
    ), f"CreateStateMachine returned state machine ARN {arn!r}"

    described = sfn.describe_state_machine(stateMachineArn=arn)
    assert described["type"] == "STANDARD", f"type read back as {described['type']!r}"
    assert described["status"] == "ACTIVE", f"status read back as {described['status']!r}"
    got = _members(described)
    for key, value in sent.items():
        assert got[key] == value, f"DescribeStateMachine {key} is {got[key]!r}, sent {value!r}"

    execution = sfn.start_execution(stateMachineArn=arn, input=json.dumps({"n": 21}))[
        "executionArn"
    ]
    # Unnamed, the execution is named with a generated UUID.
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{ctx.account}:execution:{re.escape(name)}:"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        execution,
    ), f"StartExecution returned execution ARN {execution!r}"
    deadline = time.monotonic() + 120
    while True:
        run_state = sfn.describe_execution(executionArn=execution)
        if run_state["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError("the execution was still RUNNING after 120 s")
        time.sleep(1)
    assert run_state["status"] == "SUCCEEDED", f"execution ended {run_state['status']!r}"
    output = json.loads(run_state["output"])
    assert output == {"doubled": 42, "tag": "fixed"}, f"execution output was {output!r}"

    for_execution = sfn.describe_state_machine_for_execution(executionArn=execution)
    assert for_execution["stateMachineArn"] == arn, "the execution names another state machine"
    seen = _members(for_execution)
    for key, value in sent.items():
        assert seen[key] == value, (
            f"DescribeStateMachineForExecution {key} is {seen[key]!r}, sent {value!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
