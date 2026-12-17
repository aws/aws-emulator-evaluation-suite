"""invoke-job-event-configuration-matches-get-job-details."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-job-event-configuration-matches-get-job-details"
GROUP = "lambda-invoke"
SERVICES = ["codepipeline", "lambda"]

_TAG = "invoke-job-details"
_STAGE = "Inspect"
_ACTION = "ReadJob"
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}

# The function reads its job twice: from the invoke event and through GetJobDetails, then
# reports what each carried as output variables of the same job.
_WORKER = '''
import time
import boto3

cp = boto3.client("codepipeline")


def _report(job_id, values):
    for attempt in range(6):
        try:
            cp.put_job_success_result(jobId=job_id, outputVariables=values)
            return
        except cp.exceptions.ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def handler(event, context):
    job = event["CodePipeline.job"]
    data = job["data"]
    conf = data["actionConfiguration"]["configuration"]
    details = cp.get_job_details(jobId=job["id"])["jobDetails"]
    jd = details["data"]
    jd_conf = jd["actionConfiguration"]["configuration"]
    ctx = jd.get("pipelineContext", {})
    type_id = jd.get("actionTypeId", {})
    _report(job["id"], {
        "evFunction": conf.get("FunctionName", "-"),
        "evParams": conf.get("UserParameters", "-"),
        "evHasContext": str("pipelineContext" in data),
        "evHasTypeId": str("actionTypeId" in data),
        "jdId": details.get("id", "-"),
        "jdFunction": jd_conf.get("FunctionName", "-"),
        "jdParams": jd_conf.get("UserParameters", "-"),
        "jdPipeline": ctx.get("pipelineName", "-"),
        "jdStage": ctx.get("stage", {}).get("name", "-"),
        "jdAction": ctx.get("action", {}).get("name", "-"),
        "jdExecution": ctx.get("pipelineExecutionId", "-"),
        "jdTypeId": "/".join(type_id.get(k, "-") for k in ("category", "owner", "provider", "version")),
        "jobId": job["id"],
    })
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda invoke job carries FunctionName and UserParameters in both its event and
    GetJobDetails; only GetJobDetails adds the pipeline context and the action type id.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/actions-invoke-lambda-function.html
    """
    cp = ctx.client("codepipeline")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": _TAG}]

    worker_role = ctx.unique_name("sim2real-xsvc-cpjd-fn-")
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
        PolicyName="job-worker",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
                "codepipeline:GetJobDetails", "codepipeline:PutJobSuccessResult",
                "codepipeline:PutJobFailureResult"]}],
        }),
    )
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=worker_role, PolicyName="job-worker"),
        "NoSuchEntity",
    ))
    worker_arn = iam.get_role(RoleName=worker_role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-cpjd-")
    fn_arn = _retry_propagation(
        lambda: lam.create_function(
            FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=worker_arn,
            Code={"ZipFile": _zip("index.py", _WORKER)}, Timeout=90, Tags={"sim2real": _TAG},
        ),
        "InvalidParameterValueException",
    )["FunctionArn"]
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    bucket = ctx.unique_name("sim2real-xsvc-cpjd-")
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
    s3.put_object(Bucket=bucket, Key="src/input.zip", Body=_zip("note.txt", "job details"))

    pipeline_role = ctx.unique_name("sim2real-xsvc-cpjd-pl-")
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
        PolicyName="pipeline",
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
        lambda: iam.delete_role_policy(RoleName=pipeline_role, PolicyName="pipeline"),
        "NoSuchEntity",
    ))
    pipeline_role_arn = iam.get_role(RoleName=pipeline_role)["Role"]["Arn"]
    # fixed-wait: IAM exposes no condition for a new role becoming usable; retries below guard.
    time.sleep(8)

    params = json.dumps({"marker": ctx.unique_name("p-")})
    pipeline = ctx.unique_name("sim2real-xsvc-cpjd-")
    declaration = {
        "name": pipeline,
        "roleArn": pipeline_role_arn,
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "src/input.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}],
            }]},
            {"name": _STAGE, "actions": [{
                "name": _ACTION,
                "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"},
                "configuration": {"FunctionName": fn, "UserParameters": params},
                "inputArtifacts": [{"name": "Src"}],
            }]},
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
    assert status == "Succeeded", f"the pipeline execution ended {status!r}, expected 'Succeeded'"

    rows = _settled_rows(cp, pipeline, execution_id, _STAGE, _budget(ctx, 120))
    row = max((r for r in rows if r["actionName"] == _ACTION), key=lambda r: r["startTime"])
    assert row["status"] == "Succeeded", f"the invoke action ended {row['status']!r}"
    got = row.get("output", {}).get("outputVariables", {})

    assert got.get("evFunction") == fn, (
        f"the event's FunctionName was {got.get('evFunction')!r}, expected the declared function"
    )
    assert got.get("evParams") == params, (
        f"the event's UserParameters were {got.get('evParams')!r}, expected {params!r}"
    )
    assert (got.get("jdFunction"), got.get("jdParams")) == (fn, params), (
        "GetJobDetails returned a configuration different from the declared one: "
        f"params {got.get('jdParams')!r}, function matches={got.get('jdFunction') == fn}"
    )
    assert got.get("jdId") == got.get("jobId"), (
        "GetJobDetails named a different job than the one the event carried"
    )
    assert (got.get("evHasContext"), got.get("evHasTypeId")) == ("False", "False"), (
        "the invoke event carried pipelineContext/actionTypeId: "
        f"{got.get('evHasContext')!r}/{got.get('evHasTypeId')!r}, expected both absent"
    )
    assert (got.get("jdPipeline"), got.get("jdStage"), got.get("jdAction")) == (
        pipeline, _STAGE, _ACTION
    ), (
        f"GetJobDetails pipelineContext named stage {got.get('jdStage')!r} and action "
        f"{got.get('jdAction')!r}; pipeline matches={got.get('jdPipeline') == pipeline}"
    )
    assert got.get("jdExecution") == execution_id, (
        "GetJobDetails pipelineContext named a different pipeline execution than the one that ran"
    )
    assert got.get("jdTypeId") == "Invoke/AWS/Lambda/1", (
        f"GetJobDetails actionTypeId was {got.get('jdTypeId')!r}, expected 'Invoke/AWS/Lambda/1'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
