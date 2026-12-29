"""item-reader-max-items-passes-only-the-leading-items."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "item-reader-max-items-passes-only-the-leading-items"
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
    bucket = ctx.unique_name("sim2real-sfn-maxitems-").lower()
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
    name = ctx.unique_name("sim2real-sfn-maxitems-")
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
         "Resource": f"{scope}:stateMachine:sim2real-sfn-maxitems-*"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": f"{scope}:execution:sim2real-sfn-maxitems-*"},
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
    name = ctx.unique_name("sim2real-sfn-maxitems-")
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


def _reader_map(bucket: str, reader: dict, result_path: str, child: str, nxt: str | None) -> dict:
    state = {
        "Type": "Map",
        "MaxConcurrency": 7,
        "ItemReader": {
            "Resource": "arn:aws:states:::s3:getObject",
            "ReaderConfig": reader,
            "Parameters": {"Bucket": bucket, "Key": _KEY},
        },
        "ItemProcessor": {
            "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
            "StartAt": child,
            "States": {child: {"Type": "Pass", "End": True}},
        },
        "ResultPath": result_path,
    }
    if nxt:
        state["Next"] = nxt
    else:
        state["End"] = True
    return state


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ReaderConfig MaxItems hands a Distributed Map only the first N items of an S3 JSON array, and
    its Map Run counts N items; the same object read without MaxItems yields every item.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-itemreader.html
    """
    sfn = ctx.client("stepfunctions")
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)
    s3.put_object(Bucket=bucket, Key=_KEY, Body=json.dumps(_CRATES).encode(),
                  ContentType="application/json")
    role_arn = _make_role(ctx, bucket)
    definition = {
        "StartAt": "Leading",
        "States": {
            "Leading": _reader_map(bucket, {"InputType": "JSON", "MaxItems": _LIMIT},
                                   "$.leading", "KeepLeading", "Whole"),
            "Whole": _reader_map(bucket, {"InputType": "JSON"}, "$.whole", "KeepWhole", None),
        },
    }
    sm_arn = _create_machine(ctx, sfn, definition, role_arn)

    exe_arn, exe = _execute(ctx, sfn, sm_arn, {})
    assert exe["status"] == "SUCCEEDED", (
        f"execution ended {exe['status']!r}: {exe.get('error')!r} {exe.get('cause')!r}")
    out = json.loads(exe["output"])

    leading = sorted(c["crate"] for c in out["leading"])
    want = sorted(c["crate"] for c in _CRATES[:_LIMIT])
    assert leading == want, (
        f"with MaxItems {_LIMIT} the Map processed {leading!r}, expected the first {_LIMIT} items "
        f"of the array, {want!r}")
    whole = sorted(c["crate"] for c in out["whole"])
    assert whole == sorted(c["crate"] for c in _CRATES), (
        f"without MaxItems the Map processed {whole!r}, expected all {len(_CRATES)} items")

    runs = sfn.list_map_runs(executionArn=exe_arn)["mapRuns"]
    run_prefix = sm_arn.replace(":stateMachine:", ":mapRun:", 1) + "/"
    shapes = [bool(re.fullmatch(re.escape(run_prefix) + r"[A-Za-z0-9_-]+:[0-9a-f-]{36}",
                                r["mapRunArn"])) for r in runs]
    assert shapes == [True, True], (
        f"the execution listed {len(runs)} Map Runs with ARN shapes {shapes!r}; expected two "
        "mapRun:<machine>/<map label>:<id> ARNs")
    tallies = sorted(
        (c["total"], c["succeeded"])
        for c in (sfn.describe_map_run(mapRunArn=r["mapRunArn"])["itemCounts"] for r in runs))
    assert tallies == sorted([(_LIMIT, _LIMIT), (len(_CRATES), len(_CRATES))]), (
        f"the Map Runs counted (total, succeeded) items {tallies!r}; expected one run of "
        f"{_LIMIT} and one of {len(_CRATES)}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
