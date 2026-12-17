"""definition-update-cancels-the-active-execution."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "definition-update-cancels-the-active-execution"
GROUP = "execution-modes"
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
    name = ctx.unique_name("sim2real-cpcancel-")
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
    name = ctx.unique_name("sim2real-cpcancel-")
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
    name = ctx.unique_name("sim2real-cpcancel-")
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


def _status(cp, pipeline: str, exec_id: str) -> str | None:
    """The execution's status, or None while a just-started execution is not yet readable."""
    try:
        return cp.get_pipeline_execution(pipelineName=pipeline,
                                         pipelineExecutionId=exec_id)["pipelineExecution"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineExecutionNotFoundException":
            return None
        raise


def _held_execution(cp, s3, pipeline: str, bucket: str, key: str) -> str:
    """The id of the execution whose Hold job reached the function."""
    # a first run can fail before the role's grants propagate; replace it a bounded number of times
    current = _wait(
        lambda: [e["pipelineExecutionId"] for e in
                 cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"]],
        lambda ids: len(ids) >= 1, "the execution a new pipeline starts")[0]
    for attempt in range(3):
        state = _wait(
            lambda: (s3.list_objects_v2(Bucket=bucket, Prefix=key).get("KeyCount", 0),
                     _status(cp, pipeline, current)),
            lambda st: st[0] == 1 or st[1] not in (None, "InProgress", "Stopping"),
            "the Hold action's job reaching the function")
        if state[0] == 1:
            return current
        if attempt < 2:
            current = cp.start_pipeline_execution(name=pipeline)["pipelineExecutionId"]
    raise AssertionError(f"no execution held its Hold job; the last one ended {state[1]!r}")


def _action_status(cp, pipeline: str, exec_id: str, stage: str) -> str | None:
    details = cp.list_action_executions(
        pipelineName=pipeline, filter={"pipelineExecutionId": exec_id})["actionExecutionDetails"]
    statuses = [d["status"] for d in details if d["stageName"] == stage]
    return statuses[0] if statuses else None


def _summaries(cp, pipeline: str) -> dict:
    pages = cp.get_paginator("list_pipeline_executions").paginate(pipelineName=pipeline)
    return {e["pipelineExecutionId"]: e["status"] for page in pages
            for e in page["pipelineExecutionSummaries"]}


def _execution(cp, pipeline: str, exec_id: str) -> dict:
    return cp.get_pipeline_execution(pipelineName=pipeline,
                                     pipelineExecutionId=exec_id)["pipelineExecution"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Updating a pipeline's definition while an execution runs ends that execution Cancelled
    without its later stages, as ListPipelineExecutions reports; a new execution runs the update.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/execution-modes.html
    """
    s3 = ctx.client("s3")
    lam = ctx.client("lambda")
    cp = ctx.client("codepipeline")
    bucket = _bucket(ctx, s3)
    held_key = "held/job-id"
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("readme.txt", "update while running")
    s3.put_object(Bucket=bucket, Key="src/app.zip", Body=archive.getvalue())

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
    pipeline = ctx.unique_name("sim2real-cpcancel-")
    _create_pipeline(ctx, cp, {
        "name": pipeline, "roleArn": role_arn, "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "src/app.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}],
            }]},
            {"name": "Hold", "actions": [_invoke("Wait", fn_name,
                                                 {"mode": "hold", "bucket": bucket, "key": held_key})]},
            {"name": "Finish", "actions": [_invoke("Done", fn_name, {"mode": "succeed"})]},
        ],
    })
    ctx.on_cleanup(lambda: _abandon_all(cp, pipeline))

    first = _held_execution(cp, s3, pipeline, bucket, held_key)

    declared = cp.get_pipeline(name=pipeline)["pipeline"]
    declared["stages"][1]["actions"][0]["configuration"]["UserParameters"] = json.dumps({"mode": "succeed"})
    updated = cp.update_pipeline(pipeline=declared)["pipeline"]
    assert updated["version"] == 2, f"the update produced pipeline version {updated['version']!r}"

    job_id = s3.get_object(Bucket=bucket, Key=held_key)["Body"].read().decode()
    cp.put_job_success_result(jobId=job_id)

    ended = _wait(lambda: _execution(cp, pipeline, first)["status"],
                  lambda s: s not in ("InProgress", "Stopping"), "the running execution finishing")
    assert ended == "Cancelled", f"the execution running across the update ended {ended!r}"
    assert _action_status(cp, pipeline, first, "Finish") is None, (
        f"the cancelled execution still ran Finish: {_action_status(cp, pipeline, first, 'Finish')!r}")
    assert _execution(cp, pipeline, first)["pipelineVersion"] == 1, (
        f"the cancelled execution reports version {_execution(cp, pipeline, first)['pipelineVersion']!r}")

    second = cp.start_pipeline_execution(name=pipeline)["pipelineExecutionId"]
    done = _wait(lambda: _status(cp, pipeline, second),
                 lambda s: s not in (None, "InProgress", "Stopping"), "the execution started after the update")
    assert done == "Succeeded", f"the execution started after the update ended {done!r}"
    assert _execution(cp, pipeline, second)["pipelineVersion"] == 2, (
        f"the new execution reports version {_execution(cp, pipeline, second)['pipelineVersion']!r}")

    listed = _wait(lambda: _summaries(cp, pipeline),
                   lambda m: m.get(first) == "Cancelled" and m.get(second) == "Succeeded",
                   "ListPipelineExecutions reporting both executions' final status", budget_s=60.0)
    assert (listed[first], listed[second]) == ("Cancelled", "Succeeded"), (
        f"ListPipelineExecutions lists {listed[first]!r} and {listed[second]!r} for the two executions")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
