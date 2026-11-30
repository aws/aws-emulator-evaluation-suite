"""distributed-map-items-pointer-reads-nested-array."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-items-pointer-reads-nested-array"
GROUP = "map_state"
SERVICES = ['s3', 'stepfunctions']

_SFN_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, statements=None):
    """An execution role for this check's state machine, with an optional inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-sfn-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_SFN_TRUST)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="task", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="task"), "NoSuchEntity"))
    return arn


def _machine(ctx, definition, *, sm_type="EXPRESS", statements=None):
    """Create a state machine; a fresh role takes a few seconds before it may be assumed."""
    sfn = ctx.client("stepfunctions")
    role_arn = _role(ctx, statements)
    deadline = time.monotonic() + 90.0
    while True:
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-behav-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, type=sm_type,
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or time.monotonic() > deadline:
                raise
            time.sleep(5)
    ctx.on_cleanup(lambda a=arn: _delete_state_machine(sfn, a))
    return arn


def _delete_state_machine(sfn, arn, timeout_s=300.0):
    """Delete the state machine and wait until DescribeStateMachine no longer finds it (it reads
    DELETING while executions drain); only not-found means gone, every other error raises."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except sfn.exceptions.StateMachineDoesNotExist:
        return
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except sfn.exceptions.StateMachineDoesNotExist:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"state machine {arn} still {status!r} {timeout_s}s after delete")
        time.sleep(3.0)


def _run_standard(ctx, sm_arn, payload=None, *, timeout_s=240.0):
    """Start a STANDARD execution and poll DescribeExecution until it is terminal."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload or {}))["executionArn"]
    deadline = time.monotonic() + timeout_s
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            sfn.stop_execution(executionArn=exec_arn)
            raise AssertionError(f"execution {exec_arn} still RUNNING after {timeout_s}s")
        time.sleep(2)


_ROLE_PROPAGATION_MARKER = "failed to assume the provided role"


def _run_standard_past_role_propagation(ctx, sm_arn, payload, *, propagation_s=120.0, timeout_s=240.0):
    """Start fresh STANDARD executions until one does not fail on the just-created role's
    propagation; a Distributed Map's first execution can race IAM before the trust policy is
    usable to launch child executions."""
    deadline = time.monotonic() + propagation_s
    while True:
        desc = _run_standard(ctx, sm_arn, payload, timeout_s=timeout_s)
        cause = desc.get("cause") or ""
        if desc["status"] != "FAILED" or _ROLE_PROPAGATION_MARKER not in cause:
            return desc
        if time.monotonic() >= deadline:
            return desc
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data", "concern:e2e")
def run(ctx) -> None:
    """A Distributed Map whose JSON ItemReader names an ItemsPointer iterates the array the pointer
    selects inside the S3 object, so nested datasets need no reshaping step.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-itemreader.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-items-")
    s3.create_bucket(Bucket=bucket) if ctx.region == "us-east-1" else s3.create_bucket(
        Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="nested.json",
                  Body=json.dumps({"data": {"rows": [{"x": 1}, {"x": 2}]}}).encode())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="nested.json"), "NoSuchKey"))
    definition = {"StartAt": "M", "States": {"M": {
        "Type": "Map",
        "ItemReader": {"Resource": "arn:aws:states:::s3:getObject",
                       "ReaderConfig": {"InputType": "JSON", "ItemsPointer": "/data/rows"},
                       "Parameters": {"Bucket": bucket, "Key": "nested.json"}},
        "ItemProcessor": {"ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                          "StartAt": "P", "States": {"P": {"Type": "Pass", "End": True}}},
        "End": True}}}
    statements = [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["states:StartExecution", "states:DescribeExecution",
                                       "states:StopExecution"], "Resource": "*"},
    ]
    sm_arn = _machine(ctx, definition, sm_type="STANDARD", statements=statements)
    desc = _run_standard_past_role_propagation(ctx, sm_arn, {})
    assert desc["status"] == "SUCCEEDED", (
        f"the map over /data/rows must succeed, got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    assert json.loads(desc["output"]) == [{"x": 1}, {"x": 2}], (
        f"each item under /data/rows must reach a child once, in order; got {desc['output']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
