"""invoke-action-without-job-result-stays-in-progress-until-abandoned."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-action-without-job-result-stays-in-progress-until-abandoned"
GROUP = "invoke-action"
SERVICES = ["codepipeline", "lambda"]

_BUDGET_S = 900
_HOLD_FLOOR_S = 20.0
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_FUNCTION_ARN_RE = r"^arn:aws[a-z-]*:lambda:{region}:{account}:function:{name}$"
_ROLE_ARN_RE = r"^arn:aws[a-z-]*:iam::{account}:role/{name}$"
_MARK_PREFIX = "returned/"

# The function reports the job only when its action's UserParameters say "report"; otherwise it
# records the job id in the bucket and returns normally without telling the pipeline anything.
_HANDLER = """
import os
import boto3


def handler(event, context):
    job = event["CodePipeline.job"]
    mode = job["data"]["actionConfiguration"]["configuration"].get("UserParameters", "")
    if mode == "report":
        boto3.client("codepipeline").put_job_success_result(jobId=job["id"])
        return {"reported": True}
    boto3.client("s3").put_object(
        Bucket=os.environ["MARK_BUCKET"], Key=os.environ["MARK_PREFIX"] + job["id"], Body=b"done"
    )
    return {"reported": False}
"""

_TRUST_LAMBDA = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_TRUST_PIPELINE = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, want_s: float, floor_s: float = 30.0) -> float:
    """A monotonic deadline of ``want_s`` seconds, never past what the runner leaves the check."""
    left = ctx.time_left()
    span = want_s if left is None else max(floor_s, min(want_s, left - 90.0))
    return time.monotonic() + span


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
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
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _drop_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _make_role(ctx, iam, prefix: str, trust: dict, policy: dict) -> str:
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: _drop_role(iam, r, "inline"), "NoSuchEntity"))
    assert re.match(_ROLE_ARN_RE.format(account=ctx.account, name=re.escape(name)), arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    return arn


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _source_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("payload.txt", "pipeline source\n")
    return buf.getvalue()


def _function_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(ctx, lam, name: str, role_arn: str, bucket: str) -> str:
    """Create the function, retrying only while the new execution role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _function_zip()}, Timeout=30, MemorySize=128,
                Environment={"Variables": {"MARK_BUCKET": bucket, "MARK_PREFIX": _MARK_PREFIX}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("CreateFunction never accepted the new execution role")


def _create_pipeline(cp, decl: dict) -> None:
    """Create the pipeline, retrying only while CodePipeline cannot yet assume the new role."""
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=decl, tags=[{"key": "sim2real", "value": CHECK}])
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidStructureException" or "AssumeRole" not in err.get(
                "Message", ""
            ) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _stop_and_settle(cp, pipeline: str, execution_id: str) -> None:
    """Abandon the execution if it still runs, then wait until it reads terminal."""
    try:
        cp.stop_pipeline_execution(
            pipelineName=pipeline, pipelineExecutionId=execution_id, abandon=True,
            reason="teardown",
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in (
            "PipelineExecutionNotStoppableException", "DuplicatedStopRequestException",
            "PipelineNotFoundException",
        ):
            raise
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            status = cp.get_pipeline_execution(
                pipelineName=pipeline, pipelineExecutionId=execution_id
            )["pipelineExecution"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "PipelineNotFoundException":
                return
            raise
        if status not in ("InProgress", "Stopping"):
            return
        time.sleep(2)
    raise AssertionError(f"execution of {pipeline} never left InProgress/Stopping during teardown")


def _actions(state: dict) -> dict:
    """``{(stage, action): latestExecution}`` and ``{stage: latestExecution}`` from a state read."""
    acts, stages = {}, {}
    for st in state["stageStates"]:
        stages[st["stageName"]] = st.get("latestExecution") or {}
        for a in st.get("actionStates", []):
            acts[(st["stageName"], a["actionName"])] = a.get("latestExecution") or {}
    return {"actions": acts, "stages": stages}


@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A Lambda invoke action whose function returns without PutJob*Result stays InProgress while
    its twin that reports succeeds; an abandoning stop leaves it Abandoned and the stage and
    execution Stopped, and a late success result for its job is accepted but changes neither.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cp = ctx.client("codepipeline")

    bucket = ctx.unique_name("sim2real-xsvc-cpl-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key="source/input.zip", Body=_source_zip())

    fn = ctx.unique_name("sim2real-xsvc-cpl-fn-")
    fn_role = _make_role(ctx, iam, "sim2real-xsvc-cpl-fnrole-", _TRUST_LAMBDA, {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": "*",
             "Action": ["codepipeline:PutJobSuccessResult", "codepipeline:PutJobFailureResult"]},
            {"Effect": "Allow", "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/{_MARK_PREFIX}*"},
        ],
    })
    # The execution role grants no CloudWatch Logs access; the reap still runs after the delete.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(ctx, lam, fn, fn_role, bucket)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert re.match(_FUNCTION_ARN_RE.format(
        region=ctx.region, account=ctx.account, name=re.escape(fn)), fn_arn), (
        f"CreateFunction returned an ARN of unexpected shape: {fn_arn!r}"
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    pipe_role = _make_role(ctx, iam, "sim2real-xsvc-cpl-role-", _TRUST_PIPELINE, {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                        "s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:GetBucketAcl"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
            {"Effect": "Allow", "Action": "lambda:ListFunctions", "Resource": "*"},
        ],
    })

    def invoke(name: str, mode: str) -> dict:
        return {"name": name, "actionTypeId": {"category": "Invoke", "owner": "AWS",
                                               "provider": "Lambda", "version": "1"},
                "configuration": {"FunctionName": fn, "UserParameters": mode},
                "inputArtifacts": [{"name": "Src"}], "runOrder": 1}

    pipeline = ctx.unique_name("sim2real-xsvc-cpl-pipe-")
    decl = {
        "name": pipeline, "roleArn": pipe_role, "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch", "actionTypeId": {"category": "Source", "owner": "AWS",
                                                  "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "source/input.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}], "runOrder": 1}]},
            {"name": "Report", "actions": [invoke("Reporting", "report")]},
            {"name": "Silent", "actions": [invoke("Quiet", "silent")]},
        ],
    }
    _create_pipeline(cp, decl)
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=pipeline), "PipelineNotFoundException"))

    # A new pipeline starts one execution on its own; find it.
    deadline = _deadline(ctx, 120)
    execution_id = None
    while execution_id is None:
        summaries = cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"]
        if summaries:
            execution_id = summaries[0]["pipelineExecutionId"]
            break
        assert time.monotonic() < deadline, "the new pipeline started no execution"
        time.sleep(2)
    ctx.on_cleanup(lambda e=execution_id: _stop_and_settle(cp, pipeline, e))
    assert _UUID_RE.match(execution_id), f"execution id has unexpected shape: {execution_id!r}"

    # Positive control: the reporting action completes; its latency sizes the hold below.
    deadline = _deadline(ctx, 300)
    started = None
    while True:
        view = _actions(cp.get_pipeline_state(name=pipeline))
        report = view["actions"][("Report", "Reporting")]
        if report.get("status") == "InProgress" and started is None:
            started = time.monotonic()
        if report.get("status") in ("Succeeded", "Failed", "Abandoned"):
            break
        src = view["actions"][("Source", "Fetch")].get("status")
        assert src != "Failed", f"the S3 source action failed: {view['actions'][('Source', 'Fetch')]!r}"
        assert time.monotonic() < deadline, f"the reporting action never finished: {report!r}"
        time.sleep(2)
    latency = time.monotonic() - (started or time.monotonic())
    assert report["status"] == "Succeeded", (
        f"the action whose function called PutJobSuccessResult ended {report['status']!r}: {report!r}"
    )

    # The silent function has been invoked and returned once its job id lands in the bucket.
    deadline = _deadline(ctx, 180)
    job_id = None
    while job_id is None:
        listed = s3.list_objects_v2(Bucket=bucket, Prefix=_MARK_PREFIX).get("Contents", [])
        if listed:
            job_id = listed[0]["Key"][len(_MARK_PREFIX):]
            break
        assert time.monotonic() < deadline, "the silent action's function never recorded a return"
        time.sleep(2)
    assert _UUID_RE.match(job_id), f"the invocation event carried a job id of shape {job_id!r}"
    returned_at = time.monotonic()

    # Hold at least three times the reporting twin's latency, and never under the floor.
    hold = max(_HOLD_FLOOR_S, 3 * latency)
    while True:
        view = _actions(cp.get_pipeline_state(name=pipeline))
        quiet = view["actions"][("Silent", "Quiet")]
        assert quiet.get("status") == "InProgress", (
            f"{time.monotonic() - returned_at:.0f}s after the function returned without a job "
            f"result, the action read {quiet.get('status')!r}: {quiet!r}"
        )
        assert view["stages"]["Silent"].get("status") == "InProgress", (
            f"the stage holding the unreported action read {view['stages']['Silent']!r}"
        )
        assert view["stages"]["Silent"].get("pipelineExecutionId") == execution_id, (
            "the Silent stage reports a different execution than the one the pipeline started"
        )
        if time.monotonic() - returned_at >= hold:
            break
        # poll-interval: the hold can span minutes; a read every 4 s bounds its call count.
        time.sleep(4)
    execution = cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=execution_id)
    assert execution["pipelineExecution"]["status"] == "InProgress", (
        f"after the hold the execution read {execution['pipelineExecution']['status']!r}"
    )

    stopped = cp.stop_pipeline_execution(
        pipelineName=pipeline, pipelineExecutionId=execution_id, abandon=True,
        reason="no job result was reported",
    )
    assert stopped["pipelineExecutionId"] == execution_id, (
        "StopPipelineExecution answered for a different execution than the one it was given"
    )
    deadline = _deadline(ctx, 180)
    while True:
        status = cp.get_pipeline_execution(
            pipelineName=pipeline, pipelineExecutionId=execution_id
        )["pipelineExecution"]["status"]
        if status not in ("InProgress", "Stopping"):
            break
        assert time.monotonic() < deadline, f"the abandoned execution stayed {status!r}"
        time.sleep(2)
    assert status == "Stopped", f"an abandoning stop left the execution {status!r}, not 'Stopped'"

    view = _actions(cp.get_pipeline_state(name=pipeline))
    quiet = view["actions"][("Silent", "Quiet")]
    assert quiet.get("status") == "Abandoned", (
        f"the abandoned action read {quiet.get('status')!r}, not 'Abandoned': {quiet!r}"
    )
    assert view["stages"]["Silent"].get("status") == "Stopped", (
        f"the stage of the abandoned action read {view['stages']['Silent']!r}, not 'Stopped'"
    )
    assert view["actions"][("Report", "Reporting")].get("status") == "Succeeded", (
        f"the completed action changed after the stop: {view['actions'][('Report', 'Reporting')]!r}"
    )

    # A late result for the abandoned job is accepted, yet moves nothing: three reads 2 s apart
    # still show the action Abandoned and the execution Stopped.
    late = cp.put_job_success_result(jobId=job_id)
    assert set(late) <= {"ResponseMetadata"}, f"PutJobSuccessResult returned members {sorted(late)!r}"
    for _ in range(3):
        time.sleep(2)
        after = _actions(cp.get_pipeline_state(name=pipeline))["actions"][("Silent", "Quiet")]
        assert after.get("status") == "Abandoned", (
            f"a late success result moved the abandoned action to {after.get('status')!r}"
        )
        final = cp.get_pipeline_execution(
            pipelineName=pipeline, pipelineExecutionId=execution_id
        )["pipelineExecution"]["status"]
        assert final == "Stopped", f"a late success result moved the execution to {final!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
