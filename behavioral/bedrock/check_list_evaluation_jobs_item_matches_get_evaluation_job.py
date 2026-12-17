"""list-evaluation-jobs-item-matches-get-evaluation-job."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-evaluation-jobs-item-matches-get-evaluation-job"
GROUP = "consistency"
SERVICES = ["bedrock"]

_MODEL_ID = "amazon.nova-lite-v1:0"
_PROMPTS = [
    ("What is the chemical symbol for gold?", "Au"),
    ("How many sides does a hexagon have?", "Six"),
    ("Which planet is closest to the Sun?", "Mercury"),
]


def _check_arn(ctx, arn, kind: str) -> None:
    """Assert ``arn`` names a {kind} in the caller's own account and Region."""
    pattern = rf"^arn:aws:bedrock:{re.escape(ctx.region)}:{ctx.account}:{kind}/[a-z0-9]{{12}}$"
    assert isinstance(arn, str) and re.fullmatch(pattern, arn), (
        f"the returned {kind} ARN does not have the {kind} ARN shape for this account and Region"
    )


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-evrel-").lower()
    if ctx.region == "us-east-1":
        # CreateBucket refuses a LocationConstraint naming us-east-1.
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _drop() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errs = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errs:
                    raise AssertionError(f"{len(errs)} object(s) were not deleted: {errs[:2]!r}")
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _make_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-evrel-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": ["bedrock:InvokeModel"],
             "Resource": [f"arn:aws:bedrock:{ctx.region}::foundation-model/{_MODEL_ID}"]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="eval-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="eval-io"))
    return arn


def _submit(make, attempts: int = 8):
    """Run ``make()``, retrying only while the new role's trust is not yet visible to Bedrock."""
    for i in range(attempts):
        try:
            return make()
        except ClientError as exc:
            err = exc.response["Error"]
            waiting = err["Code"] == "AccessDeniedException" or (
                err["Code"] == "ValidationException" and "role" in err.get("Message", "").lower()
            )
            if not waiting or i == attempts - 1:
                raise
            time.sleep(min(2 ** i, 15))
    raise AssertionError("unreachable")


def _halt(bedrock, arn: str) -> None:
    """Stop the job unless it is gone or finished, wait until it is terminal, then delete it."""
    try:
        bedrock.stop_evaluation_job(jobIdentifier=arn)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceNotFoundException":
            return
        if code not in ("ValidationException", "ConflictException"):
            raise
    _wait(lambda: bedrock.get_evaluation_job(jobIdentifier=arn)["status"],
          lambda st: st in ("Stopped", "Completed", "Failed"), "the job finishing", 50)
    errors = bedrock.batch_delete_evaluation_job(jobIdentifiers=[arn])["errors"]
    if errors:
        raise AssertionError(f"BatchDeleteEvaluationJob refused the job: {errors!r}")
    # The role and bucket go only once the job no longer exists.
    _wait(lambda: _gone(bedrock, arn), bool, "the deleted job disappearing", 50)


def _gone(bedrock, arn: str) -> bool:
    try:
        bedrock.get_evaluation_job(jobIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _wait(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


def _listed(bedrock, name: str) -> list:
    out = []
    for page in bedrock.get_paginator("list_evaluation_jobs").paginate(nameContains=name):
        out.extend(page["jobSummaries"])
    return out


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stopped automated evaluation job's ListEvaluationJobs entry agrees with GetEvaluationJob
    on its ARN, name, status, creation time, job and application type, task type and model.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListEvaluationJobs.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/model-evaluation-prompt-datasets-custom.html
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    lines = "\n".join(
        json.dumps({"prompt": q, "referenceResponse": a, "category": "Facts"}) for q, a in _PROMPTS
    )
    s3.put_object(Bucket=bucket, Key="dataset/facts.jsonl", Body=lines.encode())
    role_arn = _make_role(ctx, iam, bucket)

    job_name = ctx.unique_name("sim2real-evrel-").lower()
    model_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_MODEL_ID}"
    job_arn = _submit(lambda: bedrock.create_evaluation_job(
        jobName=job_name,
        roleArn=role_arn,
        evaluationConfig={"automated": {"datasetMetricConfigs": [{
            "taskType": "QuestionAndAnswer",
            "dataset": {"name": "FactsSet",
                        "datasetLocation": {"s3Uri": f"s3://{bucket}/dataset/facts.jsonl"}},
            "metricNames": ["Builtin.Accuracy"],
        }]}},
        inferenceConfig={"models": [{"bedrockModel": {"modelIdentifier": model_arn}}]},
        outputDataConfig={"s3Uri": f"s3://{bucket}/report/"},
        jobTags=[{"key": "sim2real", "value": CHECK}],
    ))["jobArn"]
    ctx.on_cleanup(lambda a=job_arn: _halt(bedrock, a))
    _check_arn(ctx, job_arn, "evaluation-job")

    bedrock.stop_evaluation_job(jobIdentifier=job_arn)
    got = _wait(lambda: bedrock.get_evaluation_job(jobIdentifier=job_arn),
                lambda r: r["status"] == "Stopped", "the job reaching Stopped",
                ctx.time_left() - 240)

    shared = ("jobArn", "jobName", "status", "creationTime", "jobType", "applicationType")

    def _agrees(items):
        own = [s for s in items if s["jobArn"] == job_arn]
        return len(own) == 1 and all(own[0].get(k) == got.get(k) for k in shared)

    items = _wait(lambda: _listed(bedrock, job_name), _agrees,
                  "the listed entry agreeing with GetEvaluationJob", 180)
    item = next(s for s in items if s["jobArn"] == job_arn)

    pairs = {k: (item.get(k), got.get(k)) for k in shared}
    assert all(a == b for a, b in pairs.values()), f"(list, get) per field: {pairs!r}"
    expected = {"jobName": job_name, "status": "Stopped", "jobType": "Automated",
                "applicationType": "ModelEvaluation"}
    assert {k: item[k] for k in expected} == expected, (
        f"listed entry is {({k: item[k] for k in expected})!r}, expected {expected!r}"
    )

    configs = got["evaluationConfig"]["automated"]["datasetMetricConfigs"]
    task_types = [c["taskType"] for c in configs]
    assert item["evaluationTaskTypes"] == task_types == ["QuestionAndAnswer"], (
        f"list task types {item['evaluationTaskTypes']!r}, get task types {task_types!r}"
    )
    get_models = [m["bedrockModel"]["modelIdentifier"] for m in got["inferenceConfig"]["models"]]
    list_models = item["inferenceConfigSummary"]["modelConfigSummary"]["bedrockModelIdentifiers"]
    assert list_models == get_models == [model_arn], (
        f"list models {list_models!r}, get models {get_models!r}, expected {[model_arn]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
