"""lambda-invoke-action-without-function-name-rejected."""
from __future__ import annotations

import copy
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-invoke-action-without-function-name-rejected"
GROUP = "lambda-invoke"
SERVICES = ["codepipeline", "lambda"]

_TAG = "invoke-needs-function-name"
_ACTION = "Call"
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}

# Echoes the action's UserParameters back as an output variable of its own job.
_WORKER = '''
import time
import boto3

cp = boto3.client("codepipeline")


def handler(event, context):
    job = event["CodePipeline.job"]
    conf = job["data"]["actionConfiguration"]["configuration"]
    for attempt in range(6):
        try:
            cp.put_job_success_result(
                jobId=job["id"], outputVariables={"echo": conf.get("UserParameters", "-")}
            )
            return
        except cp.exceptions.ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
'''


def _zip(name: str, body: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, body)
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _gone(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _retry_propagation(fn, code: str, *, attempts: int = 10):
    """Call ``fn`` until a freshly created role stops answering ``code`` (IAM propagation)."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _stop_and_delete_pipeline(cp, name: str) -> None:
    pages = cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name)
    for page in pages:
        for summary in page["pipelineExecutionSummaries"]:
            if summary["status"] == "InProgress":
                cp.stop_pipeline_execution(
                    pipelineName=name,
                    pipelineExecutionId=summary["pipelineExecutionId"],
                    abandon=True,
                    reason="teardown",
                )
    cp.delete_pipeline(name=name)


def _poll(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _failed_stage(cp, pipeline: str, execution_id: str, budget_s: float) -> dict:
    """The stage state reporting ``execution_id`` Failed, polled while the state view lags."""
    def read() -> list[dict]:
        return [
            s for s in cp.get_pipeline_state(name=pipeline)["stageStates"]
            if s.get("latestExecution", {}).get("pipelineExecutionId") == execution_id
            and s["latestExecution"].get("status") == "Failed"
        ]

    return _poll(read, bool, "a stage reporting the failed execution", budget_s)[0]


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 60))


def _pipeline_names(cp) -> set[str]:
    return {
        p["name"]
        for page in cp.get_paginator("list_pipelines").paginate()
        for p in page["pipelines"]
    }


def _settled_rows(cp, pipeline: str, execution_id: str, stage: str, budget_s: float) -> list[dict]:
    """The execution's action runs once ``stage`` has one and none is still InProgress."""
    def read() -> list[dict]:
        pages = cp.get_paginator("list_action_executions").paginate(
            pipelineName=pipeline, filter={"pipelineExecutionId": execution_id}
        )
        return [row for page in pages for row in page["actionExecutionDetails"]]

    return _poll(
        read,
        lambda rows: any(r["stageName"] == stage for r in rows)
        and all(r["status"] != "InProgress" for r in rows),
        f"the action runs of stage {stage}", budget_s,
    )


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreatePipeline refuses a Lambda invoke action whose configuration omits FunctionName;
    the same declaration naming the function is accepted and its run invokes that function.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/action-reference-Lambda.html
    """
    cp = ctx.client("codepipeline")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": _TAG}]

    worker_role = ctx.unique_name("sim2real-xsvc-cpfn-fn-")
    iam.create_role(
        RoleName=worker_role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=tag,
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=worker_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=worker_role,
        PolicyName="report-result",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
                "codepipeline:PutJobSuccessResult", "codepipeline:PutJobFailureResult"]}],
        }),
    )
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=worker_role, PolicyName="report-result"),
        "NoSuchEntity",
    ))
    worker_arn = iam.get_role(RoleName=worker_role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-cpfn-")
    fn_arn = _retry_propagation(
        lambda: lam.create_function(
            FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=worker_arn,
            Code={"ZipFile": _zip("index.py", _WORKER)}, Timeout=60, Tags={"sim2real": _TAG},
        ),
        "InvalidParameterValueException",
    )["FunctionArn"]
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    bucket = ctx.unique_name("sim2real-xsvc-cpfn-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_gone(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key="in/app.zip", Body=_zip("readme.txt", "function name"))

    pipeline_role = ctx.unique_name("sim2real-xsvc-cpfn-pl-")
    iam.create_role(
        RoleName=pipeline_role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "codepipeline.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=tag,
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=pipeline_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=pipeline_role,
        PolicyName="run-pipeline",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                 "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                            "s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket"]},
                {"Effect": "Allow", "Resource": fn_arn, "Action": "lambda:InvokeFunction"},
                {"Effect": "Allow", "Resource": "*", "Action": "lambda:ListFunctions"},
            ],
        }),
    )
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=pipeline_role, PolicyName="run-pipeline"),
        "NoSuchEntity",
    ))
    pipeline_role_arn = iam.get_role(RoleName=pipeline_role)["Role"]["Arn"]
    # fixed-wait: IAM exposes no condition for a new role becoming usable; retries below guard.
    time.sleep(8)

    marker = ctx.unique_name("u-")
    pipeline = ctx.unique_name("sim2real-xsvc-cpfn-")
    valid = {
        "name": pipeline,
        "roleArn": pipeline_role_arn,
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "in/app.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}],
            }]},
            {"name": "Invoke", "actions": [{
                "name": _ACTION,
                "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"},
                "configuration": {"FunctionName": fn, "UserParameters": marker},
                "inputArtifacts": [{"name": "Src"}],
            }]},
        ],
    }
    broken = copy.deepcopy(valid)
    del broken["stages"][1]["actions"][0]["configuration"]["FunctionName"]

    # CreatePipeline checks it can assume the role before it validates actions; wait that out.
    got = _refusal(lambda: cp.create_pipeline(pipeline=broken))
    for attempt in range(8):
        if got[0] != "InvalidStructureException":
            break
        time.sleep(min(2 ** attempt, 10))
        got = _refusal(lambda: cp.create_pipeline(pipeline=broken))
    assert got == (
        "InvalidActionDeclarationException",
        f"Action configuration for action '{_ACTION}' is missing required configuration 'FunctionName'",
    ), f"a Lambda invoke action without FunctionName was refused with {got!r}"
    assert pipeline not in _pipeline_names(cp), (
        "the refused declaration left a pipeline of that name in ListPipelines"
    )

    _retry_propagation(
        lambda: cp.create_pipeline(pipeline=valid, tags=[{"key": "sim2real", "value": _TAG}]),
        "InvalidStructureException",
    )
    ctx.on_cleanup(_gone(lambda: _stop_and_delete_pipeline(cp, pipeline), "PipelineNotFoundException"))
    declared = cp.get_pipeline(name=pipeline)["pipeline"]["stages"][1]["actions"][0]["configuration"]
    assert declared == {"FunctionName": fn, "UserParameters": marker}, (
        f"the accepted declaration reads back with configuration keys {sorted(declared)!r}"
    )

    # Creating the pipeline starts its first execution.
    first = _poll(
        lambda: cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"],
        bool, "the pipeline's first execution", _budget(ctx, 120),
    )
    execution_id = first[-1]["pipelineExecutionId"]
    status = None
    for attempt in range(3):
        status = _poll(
            lambda: cp.get_pipeline_execution(
                pipelineName=pipeline, pipelineExecutionId=execution_id
            )["pipelineExecution"]["status"],
            lambda s: s in _TERMINAL, "the pipeline execution", _budget(ctx, 300),
        )
        if status != "Failed" or attempt == 2:
            break
        # A role's first use can lose to IAM propagation; retry the failed stage, bounded.
        failed = _failed_stage(cp, pipeline, execution_id, _budget(ctx, 60))
        cp.retry_stage_execution(
            pipelineName=pipeline, stageName=failed["stageName"],
            pipelineExecutionId=execution_id, retryMode="FAILED_ACTIONS",
        )
    assert status == "Succeeded", f"the accepted pipeline's execution ended {status!r}"

    rows = _settled_rows(cp, pipeline, execution_id, "Invoke", _budget(ctx, 120))
    calls = [r for r in rows if r["actionName"] == _ACTION and r["status"] == "Succeeded"]
    assert calls, f"no Succeeded run of the invoke action; rows {[r['status'] for r in rows]!r}"
    echoed = calls[0].get("output", {}).get("outputVariables", {}).get("echo")
    assert echoed == marker, (
        f"the named function reported UserParameters {echoed!r}, expected {marker!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
