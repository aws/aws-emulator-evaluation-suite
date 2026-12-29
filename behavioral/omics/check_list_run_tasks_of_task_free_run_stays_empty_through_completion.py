"""list-run-tasks-of-task-free-run-stays-empty-through-completion."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-run-tasks-of-task-free-run-stays-empty-through-completion"
GROUP = "workflows"
SERVICES = ["omics"]

# The workflow resolves its output from its input alone, so the engine never creates a task.
_NO_TASK_WDL = """version 1.0

workflow passthrough_only {
  input {
    Int count = 3
  }
  output {
    Int doubled = count * 2
  }
}
"""
_FINISHED = ("COMPLETED", "FAILED", "CANCELLED", "DELETED")
_ENGINE_LOGS = "/aws/omics/WorkflowLog"
# The run waits for the engine to start and finish; every task listing happens inside that wait.
_RUN_WAIT_S = 1500.0


def _archive() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("main.wdl", _NO_TASK_WDL)
    return data.getvalue()


def _denial(call) -> tuple[str, str]:
    """The (code, message) ``call`` raises; when it succeeds instead, fail with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused; it returned {answer!r}")


def _skip_missing(undo, *missing: str):
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _remaining(ctx) -> float:
    left = ctx.time_left()
    return 900.0 if left is None else left


def _tasks(omics, run_id: str, **query) -> list:
    """Every task ListRunTasks reports for the run, all pages followed."""
    out = []
    for page in omics.get_paginator("list_run_tasks").paginate(id=run_id, **query):
        out.extend(page.get("items", []))
    return out


def _run_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-notask-").lower()
    # us-east-1 accepts no LocationConstraint
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def clear() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if doomed:
                left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                if left:
                    raise AssertionError(f"run outputs not removed: {left[:3]!r}")
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_skip_missing(clear, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "notask"}]})
    return bucket


def _run_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-notask-role-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]})
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": "notask"}])["Role"]["Arn"]
    ctx.on_cleanup(_skip_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents", "logs:DescribeLogStreams"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{_ENGINE_LOGS}:*"}]})
    iam.put_role_policy(RoleName=role, PolicyName="notask-access", PolicyDocument=access)
    ctx.on_cleanup(_skip_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="notask-access"), "NoSuchEntity"))
    return arn


def _run_state(omics, run_id: str) -> str:
    try:
        return omics.get_run(id=run_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "DELETED"
        raise


def _poll(read, stop, budget_s: float, label: str):
    end = time.monotonic() + max(budget_s, 30.0)
    pause = 2.0
    while True:
        got = read()
        if got in stop:
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{label} still {got!r} after {budget_s:.0f}s")
        # back off to keep a long run under a modest read count
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _drop_workflow(omics, wf_id: str):
    def go() -> None:
        # Deletion is refused while the workflow's run is still being removed.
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

    return go


def _drop_run(ctx, omics, run_id: str):
    logs = ctx.client("logs")

    def go() -> None:
        state = _run_state(omics, run_id)
        if state not in _FINISHED:
            omics.cancel_run(id=run_id)
            state = _poll(lambda: _run_state(omics, run_id), _FINISHED, 600, "the run being cancelled")
        if state != "DELETED":
            _skip_missing(lambda: omics.delete_run(id=run_id), "ResourceNotFoundException")()
        for prefix in (f"run/{run_id}", f"manifest/run/{run_id}"):
            try:
                streams = logs.describe_log_streams(logGroupName=_ENGINE_LOGS,
                                                    logStreamNamePrefix=prefix)["logStreams"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            for st in streams:
                _skip_missing(lambda n=st["logStreamName"]: logs.delete_log_stream(
                    logGroupName=_ENGINE_LOGS, logStreamName=n), "ResourceNotFoundException")()

    return go


def _begin(omics, **request) -> dict:
    """StartRun; a fresh role's not-yet-propagated refusals are the only ones retried."""
    for attempt in range(8):
        try:
            return omics.start_run(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ValidationException" and err.get("Message", "").startswith(
                ("IAM role is invalid or inaccessible", "CloudWatch Logs access denied"))
            if not propagating or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the fresh role was never accepted by StartRun")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListRunTasks answers an empty task list for a run whose workflow calls no task, at every
    read while it runs and after it COMPLETES, under any status filter; once the run is deleted
    ListRunTasks is refused as ResourceNotFoundException.
    """
    omics = ctx.client("omics")
    bucket = _run_bucket(ctx)
    role_arn = _run_role(ctx, bucket)

    wf_id = omics.create_workflow(
        name=ctx.unique_name("sim2real-notask-wf-"), engine="WDL", definitionZip=_archive(),
        requestId=ctx.unique_name("sim2real-notask-wfreq-"), tags={"sim2real": "notask"},
    )["id"]
    ctx.on_cleanup(_drop_workflow(omics, wf_id))
    assert wf_id.isdigit(), f"CreateWorkflow gave id {wf_id!r}, expected digits"
    state = _poll(lambda: omics.get_workflow(id=wf_id)["status"], ("ACTIVE", "FAILED"),
                  min(300.0, _remaining(ctx) / 4), "the workflow")
    assert state == "ACTIVE", f"the workflow ended {state!r}, expected ACTIVE"

    run_id = _begin(omics, workflowId=wf_id, roleArn=role_arn, outputUri=f"s3://{bucket}/out/",
                    name=ctx.unique_name("sim2real-notask-run-"), storageType="DYNAMIC",
                    requestId=ctx.unique_name("sim2real-notask-req-"),
                    tags={"sim2real": "notask"})["id"]
    ctx.on_cleanup(_drop_run(ctx, omics, run_id))
    assert run_id.isdigit(), f"StartRun gave id {run_id!r}, expected digits"

    # Each poll lists the run's tasks too: none may ever appear for a workflow without a task.
    seen_tasks: list = []
    statuses: list = []

    def observe() -> str:
        status = omics.get_run(id=run_id)["status"]
        statuses.append(status)
        seen_tasks.extend(_tasks(omics, run_id))
        return status

    final = _poll(observe, _FINISHED, min(_RUN_WAIT_S, _remaining(ctx) - 240), "the run")
    assert final == "COMPLETED", f"the task-free run ended {final!r}, after statuses {statuses!r}"
    assert seen_tasks == [], (
        f"ListRunTasks reported {len(seen_tasks)} task(s) for a workflow with none: {seen_tasks[:2]!r}")

    after = {flt: _tasks(omics, run_id, **({"status": flt} if flt else {}))
             for flt in (None, "COMPLETED", "FAILED")}
    assert after == {None: [], "COMPLETED": [], "FAILED": []}, (
        f"after completion ListRunTasks read {after!r}, expected no task under any filter")

    omics.delete_run(id=run_id)
    gone = _poll(lambda: _run_state(omics, run_id), ("DELETED",), 120, "the deleted run")
    assert gone == "DELETED", f"the deleted run still reads {gone!r}"
    got = _denial(lambda: _tasks(omics, run_id))
    assert got == ("ResourceNotFoundException", f"Run {run_id} not found"), (
        f"ListRunTasks on the deleted run got {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
