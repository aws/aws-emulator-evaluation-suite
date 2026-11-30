"""cancel-run-on-completed-run-leaves-it-completed."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-run-on-completed-run-leaves-it-completed"
GROUP = "workflows"
SERVICES = ["omics"]

# A workflow with no task calls: a run of it needs no container image and does no compute.
_WDL = """version 1.0

workflow sim2real_echo {
  input {
    String label = "sim2real"
  }
  output {
    String echoed = label
  }
}
"""
_TERMINAL = ("COMPLETED", "DELETED", "CANCELLED", "FAILED")


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _missing_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-runcancel-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def empty_and_drop() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                failed = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                if failed:
                    raise AssertionError(f"could not empty the output bucket: {failed[:3]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_missing_ok(empty_and_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "runcancel"}]})
    return name


def _run_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-runcancel-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "omics.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "runcancel"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_missing_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                           "logs:DescribeLogStreams"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/omics/WorkflowLog:*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="sim2real-run-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_missing_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="sim2real-run-access"), "NoSuchEntity"))
    return arn


def _workflow(ctx, omics) -> str:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.wdl", _WDL)
    wf = omics.create_workflow(
        name=ctx.unique_name("sim2real-runcancel-wf-"),
        engine="WDL",
        definitionZip=buf.getvalue(),
        requestId=ctx.unique_name("sim2real-runcancel-wfreq-"),
        tags={"sim2real": "runcancel"},
    )
    wf_id = wf["id"]

    def drop() -> None:
        # The workflow refuses deletion while its run is still being removed.
        for attempt in range(10):
            try:
                omics.delete_workflow(id=wf_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException" or attempt == 9:
                    raise
            time.sleep(min(2 ** attempt, 20))

    ctx.on_cleanup(drop)
    status = _poll(lambda: omics.get_workflow(id=wf_id)["status"], ("ACTIVE", "FAILED", "INACTIVE"),
                   min(300.0, _wait_budget(ctx, 240)))
    assert status == "ACTIVE", f"the workflow ended {status!r}, expected ACTIVE"
    return wf_id


def _poll(read, exits, budget_s: float = 1500.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value in exits:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"still {value!r} after {budget_s:.0f}s, waiting for one of {exits!r}")
        time.sleep(2)


def _start(omics, ctx, wf_id: str, role_arn: str, bucket: str) -> str:
    # A freshly created role can be refused until IAM has propagated it to the service.
    for attempt in range(8):
        try:
            return omics.start_run(
                workflowId=wf_id,
                roleArn=role_arn,
                outputUri=f"s3://{bucket}/runs/",
                name=ctx.unique_name("sim2real-runcancel-run-"),
                requestId=ctx.unique_name("sim2real-runcancel-req-"),
                storageType="DYNAMIC",
                tags={"sim2real": "runcancel"},
            )["id"]
        except ClientError as exc:
            err = exc.response["Error"]
            unpropagated = err["Code"] == "ValidationException" and err.get("Message", "").startswith((
                "IAM role is invalid or inaccessible", "CloudWatch Logs access denied")
            )
            if not unpropagated or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _retire_run(ctx, omics, run_id: str):
    """Stop the run if it is still live, wait for a terminal status, delete it, and drop its log streams."""
    logs = ctx.client("logs")

    def undo() -> None:
        try:
            status = omics.get_run(id=run_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                status = "DELETED"
            else:
                raise
        if status not in _TERMINAL:
            omics.cancel_run(id=run_id)
            _poll(lambda: omics.get_run(id=run_id)["status"], _TERMINAL, 600)
        if status != "DELETED":
            try:
                omics.delete_run(id=run_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        for prefix in (f"run/{run_id}", f"manifest/run/{run_id}"):
            try:
                streams = logs.describe_log_streams(
                    logGroupName="/aws/omics/WorkflowLog", logStreamNamePrefix=prefix
                )["logStreams"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            for stream in streams:
                logs.delete_log_stream(logGroupName="/aws/omics/WorkflowLog",
                                       logStreamName=stream["logStreamName"])

    return undo


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CancelRun on a run that already finished COMPLETED is accepted without changing it: the run
    keeps COMPLETED, and only DeleteRun removes it, after which CancelRun is refused as not found.
    """
    omics = ctx.client("omics")
    bucket = _bucket(ctx)
    role_arn = _run_role(ctx, bucket)
    wf_id = _workflow(ctx, omics)

    run_id = _start(omics, ctx, wf_id, role_arn, bucket)
    ctx.on_cleanup(_retire_run(ctx, omics, run_id))

    final = _poll(lambda: omics.get_run(id=run_id)["status"], _TERMINAL, min(1500.0, _wait_budget(ctx, 180)))
    assert final == "COMPLETED", f"the task-free run ended {final!r}, expected COMPLETED"

    accepted = omics.cancel_run(id=run_id)
    code = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert code == 202, f"CancelRun on a COMPLETED run answered HTTP {code!r}, expected 202"

    # the status must hold across repeated reads, not drift to CANCELLED after the accepted cancel
    reads = []
    # fixed-wait: a freeze read, three reads two seconds apart that must all agree
    for _ in range(3):
        reads.append(omics.get_run(id=run_id)["status"])
        time.sleep(2)
    assert reads == ["COMPLETED"] * 3, f"after CancelRun the finished run read as {reads!r}"

    omics.delete_run(id=run_id)
    gone = _poll(lambda: _run_status_or_missing(omics, run_id), ("MISSING",), 120)
    assert gone == "MISSING", f"the deleted run still reads as {gone!r}"
    got = _refusal(lambda: omics.cancel_run(id=run_id))
    assert got == ("ResourceNotFoundException", f"Run {run_id} not found"), f"cancelling a deleted run got {got!r}"


def _run_status_or_missing(omics, run_id: str) -> str:
    try:
        return omics.get_run(id=run_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "MISSING"
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
