"""sdk-s3-copy-object-task-missing-source-key-fails-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-s3-copy-object-task-missing-source-key-fails-rejected"
GROUP = "sdk-integration"
SERVICES = ["s3", "stepfunctions"]

_COPY = "arn:aws:states:::aws-sdk:s3:copyObject"


def _gone(fn, *codes):
    """A cleanup running ``fn`` that returns only on the resource's own not-found codes."""
    def run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return run


def _budget(ctx, floor_s: float = 30.0, reserve_s: float = 20.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - reserve_s)


def _role(ctx, iam, name, service, policy):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _await_deleted(ctx, sfn, arns):
    """Poll every machine in ``arns`` until it reads absent, so its role outlives it."""
    deadline = time.monotonic() + _budget(ctx, floor_s=20.0, reserve_s=10.0)
    pending = list(arns)
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
                still.append(arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
        pending = still
        if pending:
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(pending)} state machine(s) still present after delete")
            time.sleep(1)


def _machine(ctx, sfn, arns, scope, definition, role_arn, kind="STANDARD"):
    """CreateStateMachine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type=kind,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDeniedException" and attempt < 9:
                time.sleep(min(2 ** attempt, 8))
                continue
            raise
        ctx.on_cleanup(_gone(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
        arns.append(arn)
        assert arn == f"{scope}:stateMachine:{name}", f"CreateStateMachine returned ARN {arn!r}"
        return arn
    raise AssertionError("unreachable")


def _terminal(ctx, sfn, execution_arn):
    deadline = time.monotonic() + _budget(ctx)
    while True:
        d = sfn.describe_execution(executionArn=execution_arn)
        if d["status"] != "RUNNING":
            return d
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at the deadline: {d['status']!r}")
        time.sleep(2)


def _history(sfn, execution_arn):
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [e for p in pages for e in p["events"]]


def _run_settled(ctx, sfn, machine_arn, payload):
    """Start an execution; restart while the brand-new role cannot yet be assumed by the service."""
    for attempt in range(10):
        start = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))
        d = _terminal(ctx, sfn, start["executionArn"])
        if "not authorized to assume the provided role" in (d.get("cause") or "") and attempt < 9:
            time.sleep(min(2 ** attempt, 8))
            continue
        return start["executionArn"], d
    raise AssertionError("unreachable")


def _retire(ctx, sfn, arns):
    """Delete every machine and wait until each reads StateMachineDoesNotExist."""
    for arn in arns:
        sfn.delete_state_machine(stateMachineArn=arn)
    _await_deleted(ctx, sfn, arns)


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-cpm-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_gone(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name

_BODY = b"present source"


def _status(fn) -> str:
    """The HTTP status code a refused S3 call answered; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected the read to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An aws-sdk:s3:copyObject Task whose CopySource key does not exist fails with
    S3.NoSuchKeyException and writes no destination object; the same Task on a present key copies it.
    """
    iam, sfn, s3 = ctx.client("iam"), ctx.client("stepfunctions"), ctx.client("s3")
    account = ctx.client("sts").get_caller_identity()["Account"]
    scope = f"arn:aws:states:{ctx.region}:{account}"
    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="here.txt", Body=_BODY)
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        # ListBucket makes a missing key answer NoSuchKey rather than AccessDenied.
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/out-*"}]}
    role_arn = _role(ctx, iam, ctx.unique_name("sim2real-cpm-"), "states.amazonaws.com", policy)
    arns: list = []
    ctx.on_cleanup(lambda: _await_deleted(ctx, sfn, arns))
    machine = _machine(ctx, sfn, arns, scope, {"StartAt": "Copy", "States": {"Copy": {
        "Type": "Task", "Resource": _COPY, "End": True,
        "Parameters": {"Bucket": bucket, "Key.$": "$.dst", "CopySource.$": "$.src"}}}}, role_arn)

    _, ok = _run_settled(ctx, sfn, machine, {"dst": "out-ok.txt", "src": f"{bucket}/here.txt"})
    assert ok["status"] == "SUCCEEDED", f"control copy ended {ok['status']!r}: {ok.get('cause')!r}"
    copied = s3.get_object(Bucket=bucket, Key="out-ok.txt")["Body"].read()
    assert copied == _BODY, f"control copy wrote {copied!r}"

    ex, d = _run_settled(ctx, sfn, machine, {"dst": "out-miss.txt", "src": f"{bucket}/absent.txt"})
    assert (d["status"], d.get("error")) == ("FAILED", "S3.NoSuchKeyException"), (
        f"copy of a missing key ended {d['status']!r} with error {d.get('error')!r}")
    cause = re.compile(r"The specified key does not exist\. \(Service: S3, Status Code: 404, "
                       r"Request ID: [A-Z0-9]+, Extended Request ID: \S+\) \(SDK Attempt Count: \d+\)")
    assert cause.fullmatch(d.get("cause") or ""), f"execution cause was {d.get('cause')!r}"
    events = _history(sfn, ex)
    types = [e["type"] for e in events]
    assert types == ["ExecutionStarted", "TaskStateEntered", "TaskScheduled", "TaskStarted",
                     "TaskFailed", "ExecutionFailed"], f"event types were {types!r}"
    failed = next(e["taskFailedEventDetails"] for e in events if e["type"] == "TaskFailed")
    assert (failed["resourceType"], failed["resource"], failed["error"]) == (
        "aws-sdk:s3", "copyObject", "S3.NoSuchKeyException"), f"TaskFailed details were {failed!r}"

    # Nothing was written for the refused copy.
    assert _status(lambda: s3.head_object(Bucket=bucket, Key="out-miss.txt")) == "404", (
        "the refused copy left a destination object")

    _retire(ctx, sfn, arns)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
