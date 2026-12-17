"""lambda-continuation-token-reaches-the-reinvoked-function."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-continuation-token-reaches-the-reinvoked-function"
GROUP = "job-workers"
SERVICES = ["codepipeline"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded"}

# The worker answers its first job with a continuation token that names that job, and its
# continued job with output variables reporting the token it was handed.
_WORKER = '''
import boto3

pipeline = boto3.client("codepipeline")


def handler(event, context):
    job = event["CodePipeline.job"]
    data = job["data"]
    marker = data["actionConfiguration"]["configuration"]["UserParameters"]
    token = data.get("continuationToken")
    if token is None:
        pipeline.put_job_success_result(jobId=job["id"], continuationToken=marker + "/" + job["id"])
        return
    pipeline.put_job_success_result(
        jobId=job["id"],
        outputVariables={"handedToken": token, "continuedJob": job["id"]},
    )
'''


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(f"log group {name} kept returning for {budget_s}s")
            time.sleep(interval_s)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _make_role(ctx, iam, prefix: str, principal: str, statements: list) -> str:
    role = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    return arn


def _retry_while_role_settles(call, codes: tuple, attempts: int = 10):
    """IAM propagation exposes no condition to poll; retry the first use with backoff."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _stop_and_delete_pipeline(cp, name: str) -> None:
    try:
        summaries = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for summary in summaries:
        if summary["status"] == "InProgress":
            try:
                cp.stop_pipeline_execution(pipelineName=name, abandon=True,
                                           pipelineExecutionId=summary["pipelineExecutionId"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("PipelineExecutionNotStoppableException",
                                                         "DuplicatedStopRequestException"):
                    raise
    cp.delete_pipeline(name=name)


def _settled_execution(cp, name: str, budget_s: float) -> dict:
    """Poll until the pipeline's one execution reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        runs = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
        if runs:
            seen = runs[0]
            if seen["status"] in _TERMINAL:
                return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"no execution of {name} settled in {budget_s:.0f}s; last {seen!r}")
        time.sleep(2)


def _settled_actions(cp, name: str, run_id: str, wanted: set, budget_s: float = 120.0) -> list:
    """Poll the execution's action rows until every wanted action is listed in a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = [r for page in cp.get_paginator("list_action_executions").paginate(
                    pipelineName=name, filter={"pipelineExecutionId": run_id})
                for r in page["actionExecutionDetails"]]
        names = {r["actionName"] for r in rows if r["status"] in _TERMINAL}
        if wanted <= names and all(r["status"] in _TERMINAL for r in rows if r["actionName"] in wanted):
            return rows
        if time.monotonic() > deadline:
            statuses = sorted((r["actionName"], r["status"]) for r in rows)
            raise AssertionError(f"action rows did not settle in {budget_s:.0f}s: {statuses!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda job answered with a continuation token is followed by a new job for the same action,
    and the function invoked for it receives exactly that token; the action then succeeds once.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/actions-invoke-lambda-function.html
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-cp-cont-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 is the one Region that takes no LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    source = io.BytesIO()
    with zipfile.ZipFile(source, "w") as zf:
        zf.writestr("note.txt", "continuation source\n")
    s3.put_object(Bucket=bucket, Key="source.zip", Body=source.getvalue())

    fn = ctx.unique_name("sim2real-cp-cont-fn-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    worker_role = _make_role(ctx, iam, "sim2real-cp-cont-w-", "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}:*"},
        {"Effect": "Allow", "Action": ["codepipeline:PutJobSuccessResult", "codepipeline:PutJobFailureResult"],
         "Resource": "*"},
    ])
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("worker.py", _WORKER)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _retry_while_role_settles(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="worker.handler", Role=worker_role,
        Code={"ZipFile": package.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
    ), ("InvalidParameterValueException",))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pipeline_role = _make_role(ctx, iam, "sim2real-cp-cont-p-", "codepipeline.amazonaws.com", [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                       "s3:GetBucketVersioning", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["lambda:InvokeFunction"], "Resource": fn_arn},
        {"Effect": "Allow", "Action": ["lambda:ListFunctions"], "Resource": "*"},
    ])

    marker = ctx.unique_name("resume")
    name = ctx.unique_name("sim2real-cp-cont-")
    pipeline = {
        "name": name, "roleArn": pipeline_role, "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "source.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}],
            }]},
            {"name": "Work", "actions": [{
                "name": "Resume", "runOrder": 1, "namespace": "Resume",
                "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"},
                "configuration": {"FunctionName": fn, "UserParameters": marker},
                "inputArtifacts": [{"name": "Src"}],
            }]},
        ],
    }
    _retry_while_role_settles(
        lambda: cp.create_pipeline(pipeline=pipeline, tags=[{"key": "sim2real", "value": CHECK}]),
        ("InvalidStructureException",),
    )
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete_pipeline(cp, name), "PipelineNotFoundException"))

    run_summary = _settled_execution(cp, name, min(600.0, (ctx.time_left() or 900.0) - 90))
    assert run_summary["status"] == "Succeeded", (
        f"the execution ended {run_summary['status']!r}, expected 'Succeeded'"
    )
    run_id = run_summary["pipelineExecutionId"]

    rows = [r for r in _settled_actions(cp, name, run_id, {"Resume"})
            if r["actionName"] == "Resume"]
    assert len(rows) == 1, f"expected one action execution for the continued action, got {len(rows)}"
    row = rows[0]
    assert row["status"] == "Succeeded", f"the continued action ended {row['status']!r}"
    variables = row.get("output", {}).get("outputVariables")
    assert variables is not None, f"the continued action reported no output variables: {row.get('output')!r}"
    assert set(variables) == {"handedToken", "continuedJob"}, (
        f"output variable names were {sorted(variables)!r}, expected handedToken and continuedJob"
    )

    handed = variables["handedToken"]
    prefix = marker + "/"
    assert handed.startswith(prefix), (
        f"the re-invoked function was handed {handed!r}, not the token beginning {prefix!r}"
    )
    first_job = handed[len(prefix):]
    continued_job = variables["continuedJob"]
    assert _UUID.match(first_job), f"the token's job id part {first_job!r} is not a job id"
    assert _UUID.match(continued_job), f"the continued job id {continued_job!r} is not a job id"
    assert first_job != continued_job, (
        "the continued invocation carried the same job id as the first; a continuation is a new job"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
