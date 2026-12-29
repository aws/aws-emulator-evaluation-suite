"""put-job-success-revision-summary-outside-length-bounds-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-job-success-revision-summary-outside-length-bounds-rejected"
GROUP = "job-results"
SERVICES = ["codepipeline"]

_REVISION_SUMMARY_MAX = 2048
_INVOKE_ACTION = "ReportJob"
# Job ids and pipeline execution ids are both lowercase hexadecimal UUIDs.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# The function records the job it was handed in the pipeline's own bucket and leaves it open,
# so the caller settles the job itself.
_HANDLER = """
import os
import boto3

def handler(event, context):
    job = event["CodePipeline.job"]["id"]
    boto3.client("s3").put_object(Bucket=os.environ["JOB_BUCKET"], Key="handed/" + job, Body=b"")
    return {"recorded": True}
"""


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {result!r}")


def _zip_bytes(name: str, text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, text)
    return buf.getvalue()


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _own_role(ctx, iam, prefix: str, principal: str, statements: list) -> str:
    name = ctx.unique_name(prefix)[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="scoped",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="scoped"),
                             "NoSuchEntity"))
    return arn


def _retire_pipeline(cp, name: str) -> None:
    """Abandon every running execution, then delete the pipeline."""
    for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name):
        for summary in page["pipelineExecutionSummaries"]:
            if summary["status"] == "InProgress":
                cp.stop_pipeline_execution(pipelineName=name, abandon=True,
                                           pipelineExecutionId=summary["pipelineExecutionId"],
                                           reason="check finished")
    cp.delete_pipeline(name=name)


def _retry_on(codes: tuple, fn, attempts: int = 8):
    """``fn()``, retried with backoff while IAM has not yet made a new role assumable."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _invoke_state(cp, name: str, execution_id: str) -> dict:
    pages = cp.get_paginator("list_action_executions").paginate(
        pipelineName=name, filter={"pipelineExecutionId": execution_id})
    found = [d for page in pages for d in page["actionExecutionDetails"]
             if d["actionName"] == _INVOKE_ACTION]
    return found[-1] if found else {}


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 60.0)))


def _settled_invoke(ctx, cp, name: str, execution_id: str) -> dict:
    """The invoke action's execution once its listing leaves InProgress; the listing can lag the run."""
    deadline = _deadline(ctx, 120.0)
    while True:
        detail = _invoke_state(cp, name, execution_id)
        if detail.get("status") not in (None, "InProgress"):
            return detail
        assert time.monotonic() < deadline, (
            f"the action's execution is still listed as {detail.get('status')!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutJobSuccessResult refuses a currentRevision.revisionSummary of 0 or 2049 characters
    with ValidationException and leaves the job open; a 2048-character revision summary is
    accepted and completes the action and its run.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    cp = ctx.client("codepipeline")
    # The SDK refuses an empty summary itself; this client sends it so the service answers.
    raw_cp = ctx.client("codepipeline", config=Config(parameter_validation=False))

    bucket = ctx.unique_name("sim2real-cprev-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="input/source.zip",
                  Body=_zip_bytes("readme.txt", "pipeline input\n"))

    fn = ctx.unique_name("sim2real-cprev-fn-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    fn_role = _own_role(ctx, iam, "sim2real-cprev-fn-", "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/handed/*"}])
    pipe_role = _own_role(ctx, iam, "sim2real-cprev-pl-", "codepipeline.amazonaws.com", [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                       "s3:GetBucketVersioning", "s3:GetBucketLocation",
                                       "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}])

    _retry_on(("InvalidParameterValueException",), lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Role=fn_role, Handler="index.handler",
        Code={"ZipFile": _zip_bytes("index.py", _HANDLER)}, Timeout=30,
        Environment={"Variables": {"JOB_BUCKET": bucket}}, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pipeline = ctx.unique_name("sim2real-cprev-")[:100]
    declaration = {
        "name": pipeline, "roleArn": pipe_role, "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Object", "actionTypeId": {"category": "Source", "owner": "AWS",
                                                   "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "input/source.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Fetched"}]}]},
            {"name": "Report", "actions": [{
                "name": _INVOKE_ACTION, "actionTypeId": {"category": "Invoke", "owner": "AWS",
                                                         "provider": "Lambda", "version": "1"},
                "configuration": {"FunctionName": fn}}]},
        ],
    }
    _retry_on(("InvalidStructureException",), lambda: cp.create_pipeline(
        pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}]))
    ctx.on_cleanup(_teardown(lambda: _retire_pipeline(cp, pipeline), "PipelineNotFoundException"))

    # Creating a pipeline starts its first run; the function records the job it is handed.
    deadline = _deadline(ctx, 240.0)
    handed: list = []
    while not handed:
        listed = s3.list_objects_v2(Bucket=bucket, Prefix="handed/").get("Contents", [])
        handed = sorted({obj["Key"][len("handed/"):] for obj in listed})
        if not handed:
            assert time.monotonic() < deadline, "the Lambda action was never handed a job"
            time.sleep(2)
    assert len(handed) == 1, f"the function was handed {len(handed)} distinct jobs, expected one"
    job_id = handed[0]
    assert _UUID.fullmatch(job_id), f"the function was handed job id {job_id!r}, not a UUID"

    runs = cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"]
    assert len(runs) == 1, f"the new pipeline holds {len(runs)} executions, expected its first run"
    execution_id = runs[0]["pipelineExecutionId"]
    assert _UUID.fullmatch(execution_id), (
        f"the first run's execution id {execution_id!r} is not a UUID")

    revision = {"revision": "rev-0001", "changeIdentifier": "change-0001"}
    got = _refusal(lambda: raw_cp.put_job_success_result(
        jobId=job_id, currentRevision={**revision, "revisionSummary": "r" * (_REVISION_SUMMARY_MAX + 1)}))
    assert got == ("ValidationException",
                   "1 validation error detected: Value at 'currentRevision.revisionSummary' failed "
                   f"to satisfy constraint: Member must have length less than or equal to {_REVISION_SUMMARY_MAX}"), (
        f"a {_REVISION_SUMMARY_MAX + 1}-character revision summary was refused with {got!r}")

    got = _refusal(lambda: raw_cp.put_job_success_result(
        jobId=job_id, currentRevision={**revision, "revisionSummary": ""}))
    assert got == ("ValidationException",
                   "1 validation error detected: Value at 'currentRevision.revisionSummary' failed "
                   "to satisfy constraint: Member must have length greater than or equal to 1"), (
        f"an empty revision summary was refused with {got!r}")

    pending = _invoke_state(cp, pipeline, execution_id)
    assert pending.get("status") == "InProgress", (
        f"after two refused reports the action is {pending.get('status')!r}, expected InProgress")

    at_limit = "".join("0123456789"[i % 10] for i in range(_REVISION_SUMMARY_MAX))
    cp.put_job_success_result(jobId=job_id,
                              currentRevision={**revision, "revisionSummary": at_limit})

    deadline = _deadline(ctx, 180.0)
    while True:
        status = cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=execution_id)[
            "pipelineExecution"]["status"]
        if status not in ("InProgress", "Stopping"):
            break
        assert time.monotonic() < deadline, f"the run stayed {status!r} after the job succeeded"
        time.sleep(2)
    assert status == "Succeeded", f"the run ended {status!r} after a successful job report"

    detail = _settled_invoke(ctx, cp, pipeline, execution_id)
    assert detail.get("status") == "Succeeded", (
        f"the Lambda action ended {detail.get('status')!r} after the at-limit revision summary was accepted")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
