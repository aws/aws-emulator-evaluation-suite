"""prompt-optimization-job-naming-a-deleted-lambda-metric-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prompt-optimization-job-naming-a-deleted-lambda-metric-rejected"
GROUP = "cross-service"
SERVICES = ["bedrock", "lambda"]

_MODEL_SUFFIX = "amazon.nova-micro-v1:0"
_TERMINAL = ("Completed", "PartiallyCompleted", "Failed", "Stopped")

# The metric function: one .py file, handler lambda_function.lambda_handler, never raises.
_METRIC_SOURCE = '''
def compute_score(preds, golds):
    """1.0 when the prediction contains the expected word, else 0.0; higher is better."""
    scores = []
    for pred, gold in zip(preds, golds):
        scores.append(1.0 if str(gold).lower() in str(pred).lower() else 0.0)
    return {"score": sum(scores) / len(scores) if scores else 0.0, "scores": scores}


def lambda_handler(event, context):
    preds = event.get("preds", []) if isinstance(event, dict) else []
    golds = event.get("golds", []) if isinstance(event, dict) else []
    print("METRIC-EVENT " + repr({"keys": sorted(event) if isinstance(event, dict) else [],
                                  "preds": preds, "golds": golds}))
    try:
        return compute_score(preds, golds)
    except Exception as exc:
        return {"score": 0.0, "scores": [0.0] * len(preds), "error": str(exc)}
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
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-apo-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _empty_and_delete() -> None:
        while True:
            listed = s3.list_objects_v2(Bucket=name)
            keys = [{"Key": o["Key"]} for o in listed.get("Contents", [])]
            if not keys:
                break
            errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise RuntimeError(f"DeleteObjects refused {len(errors)} key(s): {errors[:2]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _metric_role(ctx, iam, fn_name: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-apo-fn-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    write_seen = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                       "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}:*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="write-seen", PolicyDocument=json.dumps(write_seen))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-seen"), "NoSuchEntity"))
    return arn


def _metric_function(ctx, lam, logs, role_arn: str, name: str) -> str:
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("lambda_function.py", _METRIC_SOURCE)
    code = buf.getvalue()
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="lambda_function.lambda_handler", Code={"ZipFile": code},
                Timeout=60, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(
        FunctionName=name, StatementId="bedrock-metric", Action="lambda:InvokeFunction",
        Principal="bedrock.amazonaws.com", SourceAccount=ctx.account,
    )
    return arn


def _target_profile(bedrock) -> str:
    """The system inference profile in this Region that routes to the target model."""
    ids = []
    for page in bedrock.get_paginator("list_inference_profiles").paginate(typeEquals="SYSTEM_DEFINED"):
        ids += [p["inferenceProfileId"] for p in page["inferenceProfileSummaries"]]
    geo = sorted(i for i in ids if i.endswith("." + _MODEL_SUFFIX) and not i.startswith("global."))
    assert geo, f"no Regional inference profile routes to {_MODEL_SUFFIX!r}"
    return geo[0]


def _stop_until_terminal(bedrock, job_arn: str, budget_s: float = 600.0) -> dict:
    """Stop the job while it runs and poll until it reports a terminal state."""
    deadline = time.monotonic() + budget_s
    stopped = False
    pause = 2.0
    while True:
        job = bedrock.get_advanced_prompt_optimization_job(jobIdentifier=job_arn)
        if job["jobStatus"] in _TERMINAL:
            return job
        if job["jobStatus"] == "InProgress" and not stopped:
            bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=job_arn)
            stopped = True
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {job['jobStatus']!r} after {budget_s} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _delete_job(bedrock, job_arn: str) -> None:
    """Stop the job if it still runs, then delete it."""
    _stop_until_terminal(bedrock, job_arn, budget_s=45.0)
    errors = bedrock.batch_delete_advanced_prompt_optimization_job(
        jobIdentifiers=[job_arn]).get("errors", [])
    if errors:
        raise RuntimeError(f"BatchDeleteAdvancedPromptOptimizationJob errors: {errors!r}")


def _job_names(bedrock) -> set:
    names = set()
    token = None
    for _ in range(50):
        page = bedrock.list_advanced_prompt_optimization_jobs(
            maxResults=100, **({"nextToken": token} if token else {}))
        names |= {j["jobName"] for j in page.get("jobSummaries", [])}
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListAdvancedPromptOptimizationJobs did not end within 50 pages")


def _wait_function_gone(lam, name: str) -> None:
    for _ in range(25):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("function still readable 50 s after DeleteFunction")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAdvancedPromptOptimizationJob refuses a dataset whose evaluationMetricLambdaArn names a
    deleted function, creates no job, and accepts the identical request once the function exists.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/advanced-prompt-optimization-evaluation.html
    """
    bedrock = ctx.client("bedrock")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")

    bucket = _bucket(ctx, s3)
    fn_name = ctx.unique_name("sim2real-xsvc-apo-metric-")
    role_arn = _metric_role(ctx, ctx.client("iam"), fn_name)
    fn_arn = _metric_function(ctx, lam, logs, role_arn, fn_name)
    profile = _target_profile(bedrock)

    template = {
        "version": "bedrock-2026-05-14",
        "templateId": "capital-city",
        "promptTemplate": "Name the capital city of {{country}}. Answer with the city name only.",
        "evaluationSamples": [
            {"inputVariables": [{"country": c}], "referenceResponse": r}
            for c, r in (("France", "Paris"), ("Japan", "Tokyo"))
        ],
        "evaluationMetricLambdaArn": fn_arn,
        "customEvaluationMetricLabel": "capital_match",
    }
    s3.put_object(Bucket=bucket, Key="input/templates.jsonl", Body=json.dumps(template).encode())

    lam.delete_function(FunctionName=fn_name)
    _wait_function_gone(lam, fn_name)

    refused_name = ctx.unique_name("sim2real-xsvc-apo-")
    request = {
        "inputConfig": {"s3Uri": f"s3://{bucket}/input/templates.jsonl"},
        "outputConfig": {"s3Uri": f"s3://{bucket}/output/"},
        "modelConfigurations": [{"modelId": profile}],
        "tags": [{"key": "sim2real", "value": CHECK}],
    }
    try:
        created = bedrock.create_advanced_prompt_optimization_job(jobName=refused_name, **request)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        stray = created["jobArn"]
        ctx.on_cleanup(lambda: _delete_job(bedrock, stray))
        _stop_until_terminal(bedrock, stray)
        raise AssertionError("a job whose metric function was deleted was accepted")
    # The tail after the head is the Lambda request id of the failed lookup.
    head = message.split(" (Service: Lambda", 1)[0]
    expected = (
        f"Entry 0 evaluationMetricLambdaArn is not accessible: Cannot access Lambda function "
        f"'{fn_arn}': Function not found: {fn_arn}:$LATEST"
    )
    assert (code, head) == ("ValidationException", expected), (
        f"refusal was {(code, message)!r}, expected ValidationException {expected!r}"
    )
    assert refused_name not in _job_names(bedrock), "the refused request left a job behind"

    restored = _metric_function(ctx, lam, logs, role_arn, fn_name)
    assert restored == fn_arn, f"the recreated function's ARN {restored!r} differs from {fn_arn!r}"
    accepted_name = ctx.unique_name("sim2real-xsvc-apo-")
    job_arn = bedrock.create_advanced_prompt_optimization_job(jobName=accepted_name, **request)["jobArn"]
    ctx.on_cleanup(lambda: _delete_job(bedrock, job_arn))
    final = _stop_until_terminal(bedrock, job_arn)
    assert final["jobName"] == accepted_name, f"job read back as {final['jobName']!r}"
    assert final["jobStatus"] in _TERMINAL, f"accepted job ended {final['jobStatus']!r}"
    assert accepted_name in _job_names(bedrock), "the accepted job is absent from the job listing"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
