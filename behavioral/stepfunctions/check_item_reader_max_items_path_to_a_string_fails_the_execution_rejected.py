"""item-reader-max-items-path-to-a-string-fails-the-execution-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "item-reader-max-items-path-to-a-string-fails-the-execution-rejected"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

_KEY = "crates.json"
_CRATES = [{"crate": f"crate-{n}"} for n in range(7)]
_LIMIT = 4


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, fallback: float = 240.0) -> float:
    left = ctx.time_left()
    return fallback if left is None else left


def _make_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-sfn-itemspath-").lower()
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _make_role(ctx, bucket: str) -> str:
    """An execution role that reads the dataset object and runs its own Map children."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-itemspath-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    scope = f"arn:aws:states:{ctx.region}:{ctx.account}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"{scope}:stateMachine:sim2real-sfn-itemspath-*"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": f"{scope}:execution:sim2real-sfn-itemspath-*"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="reader", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="reader"), "NoSuchEntity"))
    return arn


def _gone(sfn, arn: str) -> None:
    """Delete the state machine and wait until it no longer describes, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    # a deleted state machine stays DELETING for a while; its role is removed only after it is gone
    deadline = time.monotonic() + 250.0
    while time.monotonic() < deadline:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(5)  # poll-interval: a delete that takes minutes, read every few seconds
    raise AssertionError("state machine still described 250 s after its delete")


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-sfn-itemspath-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # a new role is refused until Step Functions can assume it
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _gone(sfn, a))
    assert arn == f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}", (
        "the new state machine's ARN is not stateMachine:<name>")
    return arn


def _finish(sfn, arn: str, ctx) -> dict:
    deadline = time.monotonic() + max(10.0, min(200.0, _left(ctx) - 30))
    while True:
        exe = sfn.describe_execution(executionArn=arn)
        if exe["status"] != "RUNNING":
            return exe
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {exe['status']!r}")
        time.sleep(2)


def _stop_if_running(sfn, arn: str, ctx) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)
    _finish(sfn, arn, ctx)


def _execute(ctx, sfn, sm_arn: str, payload: dict) -> tuple[str, dict]:
    """Run one execution to its end, starting again only while the new role cannot be assumed."""
    for attempt in range(6):
        arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
        ctx.on_cleanup(lambda a=arn: _stop_if_running(sfn, a, ctx))
        prefix = sm_arn.replace(":stateMachine:", ":execution:", 1)
        assert re.fullmatch(re.escape(prefix) + r":[0-9a-f-]{36}", arn), (
            "the execution ARN is not execution:<machine>:<generated name>")
        exe = _finish(sfn, arn, ctx)
        if exe["status"] != "FAILED" or "not authorized to assume" not in (exe.get("cause") or ""):
            return arn, exe
        if attempt < 5:
            time.sleep(min(2 ** (attempt + 1), 10))
    return arn, exe


def _definition(bucket: str) -> dict:
    return {
        "StartAt": "Sample",
        "States": {"Sample": {
            "Type": "Map",
            "MaxConcurrency": 7,
            "ItemReader": {
                "Resource": "arn:aws:states:::s3:getObject",
                "ReaderConfig": {"InputType": "JSON", "MaxItemsPath": "$.limit"},
                "Parameters": {"Bucket": bucket, "Key": _KEY},
            },
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                "StartAt": "Keep",
                "States": {"Keep": {"Type": "Pass", "End": True}},
            },
            "End": True,
        }},
    }


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A ReaderConfig MaxItemsPath that resolves to a string fails the execution before any item is
    processed, while the same state machine given an integer at that path reads that many items.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-itemreader.html
    """
    sfn = ctx.client("stepfunctions")
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)
    s3.put_object(Bucket=bucket, Key=_KEY, Body=json.dumps(_CRATES).encode(),
                  ContentType="application/json")
    role_arn = _make_role(ctx, bucket)
    sm_arn = _create_machine(ctx, sfn, _definition(bucket), role_arn)

    ok_arn, ok = _execute(ctx, sfn, sm_arn, {"limit": _LIMIT})
    assert ok["status"] == "SUCCEEDED", (
        f"with an integer limit the execution ended {ok['status']!r}: {ok.get('error')!r} "
        f"{ok.get('cause')!r}")
    got = sorted(c["crate"] for c in json.loads(ok["output"]))
    want = sorted(c["crate"] for c in _CRATES[:_LIMIT])
    assert got == want, f"MaxItemsPath resolving to {_LIMIT} processed {got!r}, expected {want!r}"

    word = "four"
    bad_arn, bad = _execute(ctx, sfn, sm_arn, {"limit": word})
    cause = re.escape("An error occurred while executing the state 'Sample' (entered at the event id #") + (
        r"[0-9]+" + re.escape(
            f'). The MaxItemsPath field refers to value "{word}" which is not a valid integer: $.limit'))
    ended = (bad["status"], bad.get("error"))
    assert ended == ("FAILED", "States.Runtime") and re.fullmatch(cause, bad.get("cause") or ""), (
        f"a string limit ended the execution as {(bad['status'], bad.get('error'), bad.get('cause'))!r}")
    runs = sfn.list_map_runs(executionArn=bad_arn)["mapRuns"]
    assert runs == [], f"the refused execution still started {len(runs)} Map Run(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
