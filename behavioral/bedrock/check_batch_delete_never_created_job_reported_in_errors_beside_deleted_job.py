"""batch-delete-never-created-job-reported-in-errors-beside-deleted-job."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-never-created-job-reported-in-errors-beside-deleted-job"
GROUP = "state-machine"
SERVICES = ["bedrock", "iam", "s3"]

_STOP_WAIT_S = 900.0
_GONE_WAIT_S = 240.0
_TEARDOWN_WAIT_S = 240.0
_ROLE_POLICY = "evaluation-batch-access"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, budget_s: float, pause_s: float, what: str):
    """Poll ``read()`` until ``done(value)``, bounded by ``budget_s`` and the check's own time."""
    left = ctx.time_left()
    budget = budget_s if left is None else min(budget_s, max(left - 30.0, 10.0))
    deadline = time.monotonic() + budget
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget:.0f}s")
        # poll-interval: jobs change state over minutes; the pause keeps reads inside the call budget
        time.sleep(pause_s)
        value = read()
    return value


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
            if failed:
                raise AssertionError(f"could not empty the output bucket: {failed[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _job_status_or_gone(bedrock, arn: str) -> str:
    try:
        return bedrock.get_evaluation_job(jobIdentifier=arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "<gone>"
        raise


def _stop_until_terminal(ctx, bedrock, arn: str) -> None:
    """Stop the job if it still runs and wait for a terminal state, so its bucket and role outlive it."""
    status = _job_status_or_gone(bedrock, arn)
    if status in ("InProgress",):
        try:
            bedrock.stop_evaluation_job(jobIdentifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
                raise
    _wait(
        ctx,
        lambda: _job_status_or_gone(bedrock, arn),
        lambda s: s in ("Stopped", "Completed", "Failed", "<gone>"),
        _TEARDOWN_WAIT_S,
        5.0,
        "evaluation job before teardown",
    )
    if _job_status_or_gone(bedrock, arn) != "<gone>":
        bedrock.batch_delete_evaluation_job(jobIdentifiers=[arn])


def _text_model_arn(bedrock) -> str:
    """An active on-demand Amazon text-to-text model, chosen by id so every run picks the same."""
    found = bedrock.list_foundation_models(
        byProvider="Amazon", byInferenceType="ON_DEMAND", byOutputModality="TEXT"
    )["modelSummaries"]
    usable = sorted(
        (
            m
            for m in found
            if m.get("modelLifecycle", {}).get("status") == "ACTIVE"
            and "TEXT" in m.get("inputModalities", [])
            and m["outputModalities"] == ["TEXT"]
        ),
        key=lambda m: m["modelId"],
    )
    assert usable, f"ListFoundationModels offered no active on-demand Amazon text model: {found!r}"
    return usable[0]["modelArn"]


def _create_job(bedrock, name: str, role_arn: str, model_arn: str, out_uri: str) -> str:
    """CreateEvaluationJob, retried a bounded number of times while the new role propagates."""
    request = {
        "jobName": name,
        "roleArn": role_arn,
        "evaluationConfig": {
            "automated": {
                "datasetMetricConfigs": [
                    {
                        "taskType": "QuestionAndAnswer",
                        "dataset": {"name": "Builtin.BoolQ"},
                        "metricNames": ["Builtin.Accuracy"],
                    }
                ]
            }
        },
        "inferenceConfig": {"models": [{"bedrockModel": {"modelIdentifier": model_arn}}]},
        "outputDataConfig": {"s3Uri": out_uri},
    }
    for attempt in range(8):
        try:
            return bedrock.create_evaluation_job(**request)["jobArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] in ("AccessDeniedException", "ValidationException") and (
                "role" in err.get("Message", "").lower()
            )
            if not propagating or attempt == 7:
                raise
            time.sleep(min(5 * 2**attempt, 30))
    raise AssertionError("CreateEvaluationJob never accepted the role")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A batch delete naming a stopped job and a job id never created deletes the stopped job and
    reports the unknown job, by the ARN sent, in errors with code 404; the request itself succeeds.
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-evmix-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-evmix-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"unexpected role ARN {role_arn!r}"
    )
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}"},
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
            {"Effect": "Allow", "Action": ["bedrock:InvokeModel"], "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName=_ROLE_POLICY, PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_ROLE_POLICY), "NoSuchEntity")
    )

    model_arn = _text_model_arn(bedrock)
    job_name = ctx.unique_name("sim2real-evmix-job-")
    job_arn = _create_job(bedrock, job_name, role_arn, model_arn, f"s3://{bucket}/mixed/")
    ctx.on_cleanup(lambda: _stop_until_terminal(ctx, bedrock, job_arn))
    shape = re.fullmatch(
        rf"arn:[^:]+:bedrock:{re.escape(ctx.region)}:{ctx.account}:evaluation-job/(?P<id>[a-z0-9]{{12}})", job_arn
    )
    assert shape, f"unexpected evaluation job ARN {job_arn!r}"
    job_id = shape["id"]

    ghost_id = hashlib.sha256(ctx.unique_name("ghost-").encode()).hexdigest()[:12]
    ghost_arn = f"{job_arn.rsplit('/', 1)[0]}/{ghost_id}"
    before = _job_status_or_gone(bedrock, ghost_arn)
    assert before == "<gone>", f"the never-created job id already answers {before!r}"

    bedrock.stop_evaluation_job(jobIdentifier=job_arn)
    final = _wait(
        ctx,
        lambda: bedrock.get_evaluation_job(jobIdentifier=job_arn)["status"],
        lambda s: s in ("Stopped", "Completed", "Failed"),
        _STOP_WAIT_S,
        5.0,
        "the stopped evaluation job",
    )
    assert final == "Stopped", f"a stopped evaluation job ended {final!r}, expected 'Stopped'"

    answer = bedrock.batch_delete_evaluation_job(jobIdentifiers=[job_arn, ghost_arn])
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"the mixed batch answered HTTP {status!r}, expected 202"
    assert answer["errors"] == [
        {"jobIdentifier": ghost_arn, "code": "404", "message": "Unable to locate this job to delete."}
    ], f"errors was {answer['errors']!r}, expected one 404 entry naming the never-created job ARN"
    assert answer["evaluationJobs"] == [{"jobIdentifier": job_id, "jobStatus": "Deleting"}], (
        f"evaluationJobs was {answer['evaluationJobs']!r}, expected only the stopped job, Deleting"
    )

    gone = _wait(
        ctx,
        lambda: _job_status_or_gone(bedrock, job_arn),
        lambda s: s == "<gone>",
        _GONE_WAIT_S,
        5.0,
        "GetEvaluationJob after the mixed batch delete",
    )
    assert gone == "<gone>", f"GetEvaluationJob still answered {gone!r} for the deleted job"
    after = _job_status_or_gone(bedrock, ghost_arn)
    assert after == "<gone>", f"the never-created job id answers {after!r} after the batch delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
