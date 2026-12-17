"""failed-invoke-job-withholds-the-next-stage-until-it-succeeds."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failed-invoke-job-withholds-the-next-stage-until-it-succeeds"
GROUP = "lambda-invoke"
SERVICES = ["codepipeline", "lambda"]

_TAG = "invoke-failure-gate"
_GATE = "Gate"
_AFTER = "After"
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}

# UserParameters "fail:<text>" makes the job fail with <text>; anything else succeeds and is
# echoed back as an output variable.
_WORKER = '''
import time
import boto3

cp = boto3.client("codepipeline")


def _send(call):
    for attempt in range(6):
        try:
            return call()
        except cp.exceptions.ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def handler(event, context):
    job = event["CodePipeline.job"]
    params = job["data"]["actionConfiguration"]["configuration"].get("UserParameters", "")
    if params.startswith("fail:"):
        _send(lambda: cp.put_job_failure_result(
            jobId=job["id"],
            failureDetails={"type": "JobFailed", "message": params[len("fail:"):]},
        ))
    else:
        _send(lambda: cp.put_job_success_result(jobId=job["id"], outputVariables={"echo": params}))
'''


def _zip(name: str, body: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, body)
    return buf.getvalue()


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


def _gate_error(cp, pipeline: str) -> dict:
    for stage in cp.get_pipeline_state(name=pipeline)["stageStates"]:
        if stage["stageName"] == _GATE:
            return stage["actionStates"][0].get("latestExecution", {}).get("errorDetails", {})
    return {}


def _execution_status(cp, pipeline: str, execution_id: str) -> str | None:
    """The execution's status; None while a just-started execution is not yet readable."""
    try:
        return cp.get_pipeline_execution(
            pipelineName=pipeline, pipelineExecutionId=execution_id
        )["pipelineExecution"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineExecutionNotFoundException":
            return None
        raise


def _run_to_end(ctx, cp, pipeline: str, execution_id: str, expected_failure: str | None) -> str:
    """Poll the execution to a terminal status, retrying a failure that is not the job's own."""
    status = None
    for attempt in range(3):
        status = _poll(
            lambda: _execution_status(cp, pipeline, execution_id),
            lambda s: s in _TERMINAL, "the pipeline execution", _budget(ctx, 300),
        )
        if status != "Failed" or attempt == 2:
            return status
        failed = _failed_stage(cp, pipeline, execution_id, _budget(ctx, 60))
        if expected_failure is not None and failed["stageName"] == _GATE and (
            _gate_error(cp, pipeline).get("message") == expected_failure
        ):
            return status
        # A role's first use can lose to IAM propagation; retry the failed stage, bounded.
        cp.retry_stage_execution(
            pipelineName=pipeline, stageName=failed["stageName"],
            pipelineExecutionId=execution_id, retryMode="FAILED_ACTIONS",
        )
    return status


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


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda job reported through PutJobFailureResult fails its action with the function's
    message and the next stage's function is never invoked; once the job succeeds, it is.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/action-reference-Lambda.html
    """
    cp = ctx.client("codepipeline")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": _TAG}]

    worker_role = ctx.unique_name("sim2real-xsvc-cpgt-fn-")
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
        PolicyName="job-result",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
                "codepipeline:PutJobSuccessResult", "codepipeline:PutJobFailureResult"]}],
        }),
    )
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=worker_role, PolicyName="job-result"),
        "NoSuchEntity",
    ))
    worker_arn = iam.get_role(RoleName=worker_role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-cpgt-")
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

    bucket = ctx.unique_name("sim2real-xsvc-cpgt-")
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
    s3.put_object(Bucket=bucket, Key="drop/bundle.zip", Body=_zip("gate.txt", "gate"))

    pipeline_role = ctx.unique_name("sim2real-xsvc-cpgt-pl-")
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
        PolicyName="gate-pipeline",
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
        lambda: iam.delete_role_policy(RoleName=pipeline_role, PolicyName="gate-pipeline"),
        "NoSuchEntity",
    ))
    pipeline_role_arn = iam.get_role(RoleName=pipeline_role)["Role"]["Arn"]
    # fixed-wait: IAM exposes no condition for a new role becoming usable; retries below guard.
    time.sleep(8)

    reason = f"gate refused {ctx.unique_name('r-')}"
    after_marker = ctx.unique_name("after-")
    pipeline = ctx.unique_name("sim2real-xsvc-cpgt-")

    def invoke(name: str, params: str) -> dict:
        return {"name": name, "actions": [{
            "name": f"{name}Call",
            "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"},
            "configuration": {"FunctionName": fn, "UserParameters": params},
            "inputArtifacts": [{"name": "Src"}],
        }]}

    declaration = {
        "name": pipeline,
        "roleArn": pipeline_role_arn,
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "drop/bundle.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}],
            }]},
            invoke(_GATE, f"fail:{reason}"),
            invoke(_AFTER, after_marker),
        ],
    }
    _retry_propagation(
        lambda: cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": _TAG}]),
        "InvalidStructureException",
    )
    ctx.on_cleanup(_gone(lambda: _stop_and_delete_pipeline(cp, pipeline), "PipelineNotFoundException"))

    # Creating the pipeline starts its first execution.
    first = _poll(
        lambda: cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"],
        bool, "the pipeline's first execution", _budget(ctx, 120),
    )
    failed_run = first[-1]["pipelineExecutionId"]
    status = _run_to_end(ctx, cp, pipeline, failed_run, reason)
    assert status == "Failed", f"a run whose gate job failed ended {status!r}, expected 'Failed'"

    error = _gate_error(cp, pipeline)
    assert (error.get("code"), error.get("message")) == ("JobFailed", reason), (
        f"the gate action's errorDetails were {error!r}, expected JobFailed with the job's message"
    )
    rows = _settled_rows(cp, pipeline, failed_run, _GATE, _budget(ctx, 120))
    gate_rows = [r["status"] for r in rows if r["stageName"] == _GATE]
    assert gate_rows and set(gate_rows) == {"Failed"}, (
        f"the gate action's runs in the failed execution were {gate_rows!r}, expected only Failed"
    )
    after_rows = [r for r in rows if r["stageName"] == _AFTER]
    assert after_rows == [], (
        f"the stage after a failed job ran {len(after_rows)} action(s): "
        f"{[r['status'] for r in after_rows]!r}"
    )

    current = cp.get_pipeline(name=pipeline)["pipeline"]
    current["stages"][1]["actions"][0]["configuration"]["UserParameters"] = "gate open"
    cp.update_pipeline(pipeline=current)
    second_run = cp.start_pipeline_execution(name=pipeline)["pipelineExecutionId"]
    status = _run_to_end(ctx, cp, pipeline, second_run, None)
    assert status == "Succeeded", f"the run with a succeeding gate job ended {status!r}"
    rows = _settled_rows(cp, pipeline, second_run, _AFTER, _budget(ctx, 120))
    after_done = [r for r in rows if r["stageName"] == _AFTER and r["status"] == "Succeeded"]
    assert after_done, (
        f"the stage after a succeeding job did not run; rows {[(r['stageName'], r['status']) for r in rows]!r}"
    )
    echoed = after_done[0].get("output", {}).get("outputVariables", {}).get("echo")
    assert echoed == after_marker, (
        f"the next stage's function reported {echoed!r}, expected {after_marker!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
