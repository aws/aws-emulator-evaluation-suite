"""put-job-success-result-pipeline-arn-resource-denied."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-job-success-result-pipeline-arn-resource-denied"
GROUP = "permissions"
SERVICES = ["codepipeline"]

_SOURCE_KEY = "release/bundle.zip"
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("notes.txt", "release candidate for an action history read\n")
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, budget_s: float = 240.0):
    """Poll ``read`` until ``done`` holds, bounded by the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(budget_s, left - 30 if left else budget_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15)


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for page in pages
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for i in range(0, len(doomed), 500):
        errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed[i:i + 500]}).get("Errors")
        if errors:
            raise AssertionError(f"could not delete {len(errors)} object version(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _source_bucket(ctx, s3) -> tuple[str, str, bytes]:
    bucket = ctx.unique_name("sim2real-cp-src-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 is the one Region that takes no LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_bucket_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    body = _bundle()
    version_id = s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=body)["VersionId"]
    return bucket, version_id, body


def _service_role(ctx, iam, partition: str, bucket: str, *extra: dict) -> str:
    name = ctx.unique_name("sim2real-cp-svc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "codepipeline.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                "s3:GetBucketVersioning", "s3:GetBucketAcl", "s3:GetBucketLocation",
                "s3:GetObjectTagging", "s3:GetObjectVersionTagging", "s3:ListBucket",
            ],
            "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
        }, *extra],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"), "NoSuchEntity"
    ))
    return arn


def _create_pipeline(cp, declaration: dict, **extra) -> None:
    """A fresh service role can be refused as unassumable for a few seconds; retry only that."""
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration, **extra)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidStructureException" or "AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _stop_then_delete(ctx, cp, name: str) -> None:
    try:
        runs = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for run in runs:
        if run["status"] == "InProgress":
            cp.stop_pipeline_execution(
                pipelineName=name, pipelineExecutionId=run["pipelineExecutionId"], abandon=True
            )
    for run in runs:
        _wait(
            ctx,
            lambda rid=run["pipelineExecutionId"]: cp.get_pipeline_execution(
                pipelineName=name, pipelineExecutionId=rid
            )["pipelineExecution"]["status"],
            lambda status: status in _TERMINAL,
            "the execution to stop",
            budget_s=90,
        )
    _teardown(lambda: cp.delete_pipeline(name=name), "PipelineNotFoundException")()


_HANDLER = """
import time

import boto3
from botocore.exceptions import ClientError

pipeline = boto3.client("codepipeline")


def handler(event, context):
    job_id = event["CodePipeline.job"]["id"]
    code = None
    for attempt in range(6):
        try:
            pipeline.put_job_success_result(jobId=job_id, outputVariables={"outcome": "reported"})
            return "success reported"
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "AccessDeniedException":
                raise
            # a just-attached role policy can take a few seconds to apply
            time.sleep(5)
    pipeline.put_job_failure_result(
        jobId=job_id,
        failureDetails={"type": "JobFailed", "message": "success report refused: " + code},
    )
    return "failure reported"
"""


def _handler_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("worker.py", _HANDLER)
    return buf.getvalue()


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _worker(ctx, iam, lam, logs, role_name: str, report_resource: str) -> str:
    """A function whose role may report success only on ``report_resource``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "codepipeline:PutJobSuccessResult",
             "Resource": report_resource},
            {"Effect": "Allow", "Action": "codepipeline:PutJobFailureResult", "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="job-results",
                        PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="job-results"),
        "NoSuchEntity",
    ))
    fn = role_name
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="worker.handler",
                Code={"ZipFile": _handler_zip()}, Timeout=60, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # a fresh execution role is refused as unassumable until it propagates
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _invoke(action: str, function: str) -> dict:
    return {
        "name": action, "runOrder": 1,
        "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda",
                         "version": "1"},
        "configuration": {"FunctionName": function},
    }


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutJobSuccessResult has no resource-level permission: a role allowing it only on the pipeline's
    ARN is refused with AccessDeniedException, while the same call under Resource "*" succeeds.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cp = ctx.client("codepipeline")

    bucket, _, _ = _source_bucket(ctx, s3)
    name = ctx.unique_name("sim2real-cp-perm-")
    scoped_fn = ctx.unique_name("sim2real-cp-scoped-")
    open_fn = ctx.unique_name("sim2real-cp-open-")
    open_arn = _worker(ctx, iam, lam, logs, open_fn, "*")
    partition = open_arn.split(":")[1]
    pipeline_arn = f"arn:{partition}:codepipeline:{ctx.region}:{ctx.account}:{name}"
    scoped_arn = _worker(ctx, iam, lam, logs, scoped_fn, pipeline_arn)
    role_arn = _service_role(
        ctx, iam, partition, bucket,
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [scoped_arn, open_arn]},
        {"Effect": "Allow", "Action": "lambda:ListFunctions", "Resource": "*"},
    )
    declaration = {
        "name": name,
        "roleArn": role_arn,
        "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Bundle",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "BundleOut"}],
            }]},
            {"name": "Report", "actions": [_invoke("ScopedGrant", scoped_fn),
                                           _invoke("WildcardGrant", open_fn)]},
        ],
    }
    _create_pipeline(cp, declaration, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _stop_then_delete(ctx, cp, name))
    assert cp.get_pipeline(name=name)["metadata"]["pipelineArn"] == pipeline_arn, (
        "the pipeline's ARN differs from the one its role policy names"
    )

    execution_id = _wait(
        ctx,
        lambda: cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"],
        lambda r: len(r) >= 1,
        "the execution pipeline creation starts",
    )[0]["pipelineExecutionId"]
    final = _wait(
        ctx,
        lambda: cp.get_pipeline_execution(pipelineName=name, pipelineExecutionId=execution_id)[
            "pipelineExecution"]["status"],
        lambda status: status in _TERMINAL,
        "the execution to finish",
    )

    def _reported(history) -> bool:
        settled = {
            d["actionName"] for d in history
            if d["stageName"] == "Report" and d.get("status") in _TERMINAL
            and "executionResult" in d.get("output", {})
        }
        return settled >= {"ScopedGrant", "WildcardGrant"}

    actions = _wait(
        ctx,
        lambda: [
            d
            for page in cp.get_paginator("list_action_executions").paginate(
                pipelineName=name, filter={"pipelineExecutionId": execution_id}
            )
            for d in page["actionExecutionDetails"]
        ],
        _reported,
        "both Report actions to be listed with a final status and an output",
        budget_s=90,
    )
    assert final == "Failed", f"an execution with one refused success report ended {final!r}"
    by_action = {d["actionName"]: d for d in actions if d["stageName"] == "Report"}
    assert sorted(by_action) == ["ScopedGrant", "WildcardGrant"], (
        f"Report stage entries: {sorted(by_action)!r}"
    )

    control = by_action["WildcardGrant"]
    assert control["status"] == "Succeeded", (
        f"the action whose role allows PutJobSuccessResult on '*' ended {control['status']!r}"
    )
    assert control["output"]["outputVariables"] == {"outcome": "reported"}, (
        "the accepted success report's output variables are "
        f"{control['output']['outputVariables']!r}"
    )

    refused = by_action["ScopedGrant"]
    result = refused["output"]["executionResult"]
    assert result.get("externalExecutionSummary") == "success report refused: AccessDeniedException", (
        "the function whose role names the pipeline ARN reported "
        f"{result.get('externalExecutionSummary')!r}, expected its success report refused with "
        "AccessDeniedException"
    )
    assert refused["status"] == "Failed", (
        f"the action whose success report was refused ended {refused['status']!r}"
    )
    assert result.get("errorDetails", {}).get("code") == "JobFailed", (
        f"the refused action's errorDetails are {result.get('errorDetails')!r}"
    )
    assert refused["output"]["outputVariables"] == {}, (
        "a refused success report still published output variables "
        f"{refused['output']['outputVariables']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
