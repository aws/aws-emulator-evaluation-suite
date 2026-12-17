"""failed-variable-check-rule-reports-error-details."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failed-variable-check-rule-reports-error-details"
GROUP = "stage-conditions"
SERVICES = ["codepipeline"]

_HANDLER = '''
import json
import boto3

def handler(event, context):
    job = event["CodePipeline.job"]
    params = json.loads(job["data"]["actionConfiguration"]["configuration"]["UserParameters"])
    pipeline = boto3.client("codepipeline")
    if params["mode"] == "hold":
        boto3.client("s3").put_object(Bucket=params["bucket"], Key=params["key"], Body=job["id"].encode())
    elif params["mode"] == "fail":
        pipeline.put_job_failure_result(
            jobId=job["id"], failureDetails={"type": "JobFailed", "message": "declined by the function"})
    else:
        pipeline.put_job_success_result(jobId=job["id"])
    return {"mode": params["mode"]}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(read, done, what: str, budget_s: float = 240.0):
    """Read until ``done(value)``; raises naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-cprule-")
    if ctx.region == "us-east-1":  # the one Region whose CreateBucket takes no LocationConstraint
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _empty_and_drop(s3, bucket: str) -> None:
    for attempt in range(6):
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors", [])
                if errors:
                    raise AssertionError(f"{len(errors)} object version(s) were not deleted: {errors[:2]!r}")
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            # an artifact written by a run that was still finishing lands after the listing
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _role(ctx, iam, service: str, policy: dict) -> str:
    name = ctx.unique_name("sim2real-cprule-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _function(ctx, lam, bucket: str) -> str:
    iam = ctx.client("iam")
    role_arn = _role(ctx, iam, "lambda.amazonaws.com", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["codepipeline:PutJobSuccessResult",
                                       "codepipeline:PutJobFailureResult"], "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
    ]})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    name = ctx.unique_name("sim2real-cprule-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # a role created moments ago is not yet assumable by Lambda
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _invoke(name: str, fn_name: str, params: dict) -> dict:
    return {
        "name": name,
        "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"},
        "configuration": {"FunctionName": fn_name, "UserParameters": json.dumps(params)},
        "inputArtifacts": [{"name": "Src"}],
    }


def _create_pipeline(ctx, cp, declaration: dict) -> None:
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            # the service role is checked for assumability, which lags its creation
            if exc.response["Error"]["Code"] != "InvalidStructureException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=declaration["name"]),
                             "PipelineNotFoundException"))


def _abandon_all(cp, pipeline: str) -> None:
    """Abandons every unfinished execution and waits until each one has ended."""

    def unfinished() -> list:
        pages = cp.get_paginator("list_pipeline_executions").paginate(pipelineName=pipeline)
        return [e for page in pages for e in page["pipelineExecutionSummaries"]
                if e["status"] in ("InProgress", "Stopping")]

    try:
        live = unfinished()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for summary in live:
        try:
            cp.stop_pipeline_execution(pipelineName=pipeline,
                                       pipelineExecutionId=summary["pipelineExecutionId"],
                                       abandon=True, reason="teardown")
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("PipelineExecutionNotStoppableException",
                                                     "DuplicatedStopRequestException"):
                raise
    if live:
        _wait(unfinished, lambda rest: not rest, "the abandoned executions ending", budget_s=90.0)


def _rule(name: str, value: str) -> dict:
    return {
        "name": name,
        "ruleTypeId": {"category": "Rule", "owner": "AWS", "provider": "VariableCheck", "version": "1"},
        "configuration": {"Variable": "#{SourceVariables.ObjectKey}", "Value": value, "Operator": "EQ"},
    }


@tags("axis:rejection", "cap:c4", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A VariableCheck rule whose value does not match fails its entry condition, and
    ListRuleExecutions reports that rule Failed with errorDetails while its matching sibling succeeds.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/rule-reference-VariableCheck.html
    """
    s3 = ctx.client("s3")
    lam = ctx.client("lambda")
    cp = ctx.client("codepipeline")
    bucket = _bucket(ctx, s3)
    source_key = "src/app.zip"
    wrong_key = "src/other.zip"
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("readme.txt", "entry condition")
    s3.put_object(Bucket=bucket, Key=source_key, Body=archive.getvalue())

    fn_arn = _function(ctx, lam, bucket)
    fn_name = fn_arn.rsplit(":", 1)[-1]
    role_arn = _role(ctx, ctx.client("iam"), "codepipeline.amazonaws.com", {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                           "s3:GetBucketVersioning", "s3:GetBucketLocation"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
            {"Effect": "Allow", "Action": "lambda:ListFunctions", "Resource": "*"},
        ]})
    pipeline = ctx.unique_name("sim2real-cprule-")
    _create_pipeline(ctx, cp, {
        "name": pipeline, "roleArn": role_arn, "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": source_key,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}],
                "namespace": "SourceVariables",
            }]},
            {"name": "Gate",
             "beforeEntry": {"conditions": [{"result": "FAIL", "rules": [
                 _rule("KeyMatches", source_key), _rule("KeyDiffers", wrong_key)]}]},
             "actions": [_invoke("Done", fn_name, {"mode": "succeed"})]},
        ],
    })
    ctx.on_cleanup(lambda: _abandon_all(cp, pipeline))

    exec_id = _wait(
        lambda: [e["pipelineExecutionId"] for e in
                 cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"]],
        lambda ids: len(ids) == 1, "the execution a new pipeline starts")[0]
    final = _wait(
        lambda: cp.get_pipeline_execution(pipelineName=pipeline,
                                          pipelineExecutionId=exec_id)["pipelineExecution"]["status"],
        lambda s: s not in ("InProgress", "Stopping"), "the execution finishing")
    assert final == "Failed", f"an execution whose entry condition fails ended {final!r}"

    def rules():
        pages = cp.get_paginator("list_rule_executions").paginate(
            pipelineName=pipeline, filter={"pipelineExecutionId": exec_id})
        return {d["ruleName"]: d for page in pages for d in page["ruleExecutionDetails"]}

    seen = _wait(rules, lambda r: r and all(d["status"] != "InProgress" for d in r.values()),
                 "the rule executions reaching a terminal status")
    assert sorted(seen) == ["KeyDiffers", "KeyMatches"], f"rule executions listed: {sorted(seen)!r}"
    differs, matches = seen["KeyDiffers"], seen["KeyMatches"]
    assert differs["status"] == "Failed", f"the mismatching rule reads {differs['status']!r}"
    result = differs["output"]["executionResult"]
    assert result.get("errorDetails") == {"code": "JobFailed"}, (
        f"the failed rule's errorDetails are {result.get('errorDetails')!r}")
    assert result.get("externalExecutionSummary") == (
        f"VariableCheck rule failed for the operator EQ. Expected the value {wrong_key} "
        f"but instead got {source_key}"), f"the failed rule's summary is {result.get('externalExecutionSummary')!r}"
    assert differs["input"]["resolvedConfiguration"]["Variable"] == source_key, (
        f"the variable resolved to {differs['input']['resolvedConfiguration'].get('Variable')!r}")

    assert matches["status"] == "Succeeded", f"the matching rule reads {matches['status']!r}"
    assert matches["output"]["executionResult"] == {
        "externalExecutionSummary": "VariableCheck rule succeeded."}, (
        f"the matching rule's result is {matches['output']['executionResult']!r}")

    gated = [d for d in cp.list_action_executions(
        pipelineName=pipeline, filter={"pipelineExecutionId": exec_id})["actionExecutionDetails"]
        if d["stageName"] == "Gate"]
    assert gated == [], f"the stage whose entry condition failed still ran {len(gated)} action(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
