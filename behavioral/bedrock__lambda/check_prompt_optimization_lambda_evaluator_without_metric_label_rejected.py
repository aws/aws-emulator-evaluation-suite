"""prompt-optimization-lambda-evaluator-without-metric-label-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prompt-optimization-lambda-evaluator-without-metric-label-rejected"
GROUP = "cross-service"
SERVICES = ["bedrock", "lambda"]

_TARGET_MODEL = "us.amazon.nova-micro-v1:0"
_TERMINAL = ("Completed", "PartiallyCompleted", "Failed", "Stopped")

_GRADER = '''def compute_score(preds, golds):
    """Share of answers that equal the reference after trimming and lowering case."""
    scores = [1.0 if str(p).strip().lower() == str(g).strip().lower() else 0.0
              for p, g in zip(preds, golds)]
    return {"score": sum(scores) / len(scores) if scores else 0.0, "scores": scores}


def lambda_handler(event, context):
    return compute_score(event.get("preds", []), event.get("golds", []))
'''


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _clear_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise RuntimeError(f"DeleteObjects left {len(errors)} object(s): {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _job_names(bedrock):
    names = set()
    kwargs = {}
    while True:
        page = bedrock.list_advanced_prompt_optimization_jobs(**kwargs)
        names.update(j["jobName"] for j in page.get("jobSummaries", []))
        if not page.get("nextToken"):
            return names
        kwargs = {"nextToken": page["nextToken"]}


def _stop_then_delete(bedrock, job_arn, budget_s):
    """Stop the job unless it already ended, poll it to a terminal status, then delete it."""
    status = bedrock.get_advanced_prompt_optimization_job(jobIdentifier=job_arn)["jobStatus"]
    if status not in _TERMINAL and status != "Stopping":
        bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=job_arn)
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while bedrock.get_advanced_prompt_optimization_job(
        jobIdentifier=job_arn
    )["jobStatus"] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job did not reach a terminal status within {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    errors = bedrock.batch_delete_advanced_prompt_optimization_job(
        jobIdentifiers=[job_arn]
    )["errors"]
    if errors:
        raise RuntimeError(f"BatchDeleteAdvancedPromptOptimizationJob refused: {errors!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes")
def run(ctx) -> None:
    """A template naming a Lambda evaluator with no customEvaluationMetricLabel is refused at create
    and no job exists; the same template with a label is accepted.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/advanced-prompt-optimization-evaluation.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    bedrock = ctx.client("bedrock")

    bucket = ctx.unique_name("sim2real-apo-label-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-apo-grader-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", _GRADER)
    grader = ctx.unique_name("sim2real-apo-grader-")
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=grader, Runtime="python3.12", Role=role_arn,
                Handler="lambda_function.lambda_handler", Timeout=60,
                Code={"ZipFile": buf.getvalue()}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; bounded wait for IAM.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=grader),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=grader, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    lam.add_permission(
        FunctionName=grader, StatementId="prompt-optimizer", Action="lambda:InvokeFunction",
        Principal="bedrock.amazonaws.com", SourceAccount=ctx.account,
    )
    grader_arn = lam.get_function(FunctionName=grader)["Configuration"]["FunctionArn"]

    row = {
        "version": "bedrock-2026-05-14",
        "templateId": "planet-count",
        "promptTemplate": "Answer with a number only. {{question}}",
        "evaluationMetricLambdaArn": grader_arn,
        "evaluationSamples": [{"inputVariables": [{"question": "How many planets orbit the Sun?"}],
                               "referenceResponse": "8"}],
    }
    s3.put_object(Bucket=bucket, Key="unlabelled.jsonl", Body=json.dumps(row).encode())
    s3.put_object(Bucket=bucket, Key="labelled.jsonl",
                  Body=json.dumps({**row, "customEvaluationMetricLabel": "Exact number"}).encode())

    def create(name, key):
        return bedrock.create_advanced_prompt_optimization_job(
            jobName=name,
            inputConfig={"s3Uri": f"s3://{bucket}/{key}"},
            outputConfig={"s3Uri": f"s3://{bucket}/results/"},
            modelConfigurations=[{"modelId": _TARGET_MODEL, "inferenceConfig": {"maxTokens": 16}}],
            tags=[{"key": "sim2real", "value": CHECK}],
        )["jobArn"]

    refused_name = ctx.unique_name("sim2real-apo-nolabel-")
    got = _refusal(lambda: create(refused_name, "unlabelled.jsonl"))
    assert got == (
        "ValidationException",
        "Entry 0 customEvaluationMetricLabel cannot be null or empty when customLLMJConfig "
        "or evaluationMetricLambdaArn is provided",
    ), f"an evaluator ARN without a metric label gave {got!r}"
    assert refused_name not in _job_names(bedrock), "the refused create still left a job listed"

    accepted_name = ctx.unique_name("sim2real-apo-labelled-")
    job_arn = create(accepted_name, "labelled.jsonl")
    ctx.on_cleanup(_teardown(lambda: _stop_then_delete(bedrock, job_arn, 50.0),
                             "ResourceNotFoundException"))
    try:
        job = bedrock.get_advanced_prompt_optimization_job(jobIdentifier=job_arn)
        # The list may show a new job late; poll it to a bounded deadline.
        listed = False
        for attempt in range(8):
            listed = accepted_name in _job_names(bedrock)
            if listed:
                break
            time.sleep(min(2 ** attempt, 10))
    finally:
        # The grader and its role are deleted only after the job has ended.
        _stop_then_delete(bedrock, job_arn, max(60.0, ctx.time_left() - 90.0))
    assert job["jobName"] == accepted_name, f"the accepted job reads back as {job['jobName']!r}"
    assert job["inputConfig"]["s3Uri"] == f"s3://{bucket}/labelled.jsonl", (
        f"the accepted job reads input {job['inputConfig']!r}"
    )
    assert listed, "the accepted job is missing from the job list"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
