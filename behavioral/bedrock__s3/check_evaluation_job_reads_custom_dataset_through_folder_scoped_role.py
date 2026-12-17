"""evaluation-job-reads-custom-dataset-through-folder-scoped-role."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "evaluation-job-reads-custom-dataset-through-folder-scoped-role"
GROUP = "data-plane"
SERVICES = ["bedrock", "s3"]

# A public catalog model id that serves on-demand inference in the regions this suite targets.
_MODEL = "amazon.nova-lite-v1:0"
_METRIC = "Builtin.Accuracy"
_ENDED = ("Completed", "Failed", "Stopped", "Deleting")
_QUESTIONS = {
    "Q7101": ("What is two plus two? Tag Q7101.", "4"),
    "Q7102": ("What colour is a clear daytime sky? Tag Q7102.", "blue"),
    "Q7103": ("How many legs does a spider have? Tag Q7103.", "8"),
}


def _cleanup(undo, *gone):
    def _do():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _do


def _service_role(ctx, iam, bucket, model_arn):
    """A role granting the documented S3 actions on the bucket ARN and its folder paths only."""
    name = ctx.unique_name("sim2real-xsvc-evds-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {
            "Sid": "ReadDataset",
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/questions/*"],
        },
        {
            "Sid": "WriteResults",
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject", "s3:GetBucketLocation",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/scores/*"],
        },
        {
            "Sid": "InvokeEvaluatedModel",
            "Effect": "Allow",
            "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
            "Resource": [model_arn],
        },
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="eval", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="eval"),
                            "NoSuchEntity"))
    return arn


def _record_faults(line, question):
    """What a scored record lacks: its dataset line, the evaluated model's answer, an Accuracy score."""
    prompt, reference = question
    faults = [f"field {k!r} present" for k in line if "error" in k.lower() or "fail" in k.lower()]
    given = line.get("inputRecord") or {}
    if given.get("prompt") != prompt or given.get("referenceResponse") != reference:
        faults.append(f"inputRecord is {given!r}")
    answers = line.get("modelResponses")
    if not isinstance(answers, list) or len(answers) != 1:
        faults.append(f"modelResponses is {str(answers)[:160]!r}")
    else:
        if answers[0].get("modelIdentifier") != _MODEL:
            faults.append(f"modelIdentifier is {answers[0].get('modelIdentifier')!r}")
        reply = answers[0].get("response")
        if not isinstance(reply, str) or not reply.strip():
            faults.append(f"response is {reply!r}")
        faults.extend(f"modelResponses field {k!r} present"
                      for k in answers[0] if "error" in k.lower() or "fail" in k.lower())
    scores = (line.get("automatedEvaluationResult") or {}).get("scores")
    named = [x for x in scores if x.get("metricName") == _METRIC] if isinstance(scores, list) else []
    if len(named) != 1:
        faults.append(f"scores are {scores!r}")
    else:
        value = named[0].get("result")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
            faults.append(f"Accuracy result is {value!r}")
    return faults


def _start(bedrock, request):
    """CreateEvaluationJob, backing off only while the new role cannot yet be assumed."""
    for attempt in range(10):
        try:
            return bedrock.create_evaluation_job(**request)["jobArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            waiting_on_role = err["Code"] == "AccessDeniedException" or (
                err["Code"] == "ValidationException" and "role" in err.get("Message", "").lower()
            )
            if not waiting_on_role or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _wind_down(bedrock, arn):
    """Stop the job if it still runs, then wait for it to end before its role and bucket go."""
    if bedrock.get_evaluation_job(jobIdentifier=arn)["status"] not in _ENDED + ("Stopping",):
        try:
            bedrock.stop_evaluation_job(jobIdentifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
    stop_at = time.monotonic() + 600
    while bedrock.get_evaluation_job(jobIdentifier=arn)["status"] not in _ENDED:
        if time.monotonic() > stop_at:
            raise AssertionError("evaluation job did not end during cleanup")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "cap:c4", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An evaluation job whose role holds the documented S3 actions on the bucket and folder ARNs
    reads its custom dataset from S3 and writes one record per prompt under the output s3Uri,
    holding that dataset line, the evaluated model's response and an Accuracy score in [0, 1].

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/automatic-service-roles.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/model-evaluation-prompt-datasets.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bedrock = ctx.client("bedrock")

    bucket = ctx.unique_name("sim2real-xsvc-evds-").lower()
    place = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **place)

    def _remove_bucket():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_cleanup(_remove_bucket, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    dataset = "\n".join(
        json.dumps({"prompt": prompt, "referenceResponse": answer, "category": "basics"})
        for prompt, answer in _QUESTIONS.values()
    )
    s3.put_object(Bucket=bucket, Key="questions/basics.jsonl", Body=dataset.encode("utf-8"))

    model_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_MODEL}"
    role_arn = _service_role(ctx, iam, bucket, model_arn)

    job_name = ctx.unique_name("sim2real-xsvc-evds-")
    arn = _start(bedrock, {
        "jobName": job_name,
        "roleArn": role_arn,
        "evaluationConfig": {"automated": {"datasetMetricConfigs": [{
            "taskType": "QuestionAndAnswer",
            "dataset": {"name": "basics",
                        "datasetLocation": {"s3Uri": f"s3://{bucket}/questions/basics.jsonl"}},
            "metricNames": [_METRIC],
        }]}},
        "inferenceConfig": {"models": [{"bedrockModel": {"modelIdentifier": model_arn}}]},
        "outputDataConfig": {"s3Uri": f"s3://{bucket}/scores/"},
        "jobTags": [{"key": "sim2real", "value": CHECK}],
    })
    ctx.on_cleanup(lambda job_arn=arn: _wind_down(bedrock, job_arn))

    left = ctx.time_left()
    budget = 1700.0 if left is None else max(1.0, min(1700.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        job = bedrock.get_evaluation_job(jobIdentifier=arn)
        if job["status"] in _ENDED:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluation job still {job['status']!r} after {budget:.0f}s")
        time.sleep(2)
    assert job["status"] == "Completed", (
        f"expected Completed, got {job['status']!r}: {job.get('failureMessages')!r}"
    )

    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="scores/"):
        keys.extend(o["Key"] for o in page.get("Contents", []))
    records = [k for k in keys if k.endswith("_output.jsonl")]
    assert records, f"expected a scored-records .jsonl under scores/, got {keys!r}"
    text = "".join(s3.get_object(Bucket=bucket, Key=k)["Body"].read().decode("utf-8") for k in records)
    lines = [json.loads(line) for line in text.splitlines() if line.strip()]
    assert len(lines) == len(_QUESTIONS), (
        f"expected one scored record per dataset line ({len(_QUESTIONS)}), got {len(lines)} in {records!r}"
    )
    by_tag = {}
    for line in lines:
        prompt = (line.get("inputRecord") or {}).get("prompt", "")
        matched = [tag for tag in _QUESTIONS if f"Tag {tag}." in str(prompt)]
        assert len(matched) == 1, f"expected each record's inputRecord to name one dataset prompt, got {prompt!r}"
        by_tag[matched[0]] = line
    assert sorted(by_tag) == sorted(_QUESTIONS), (
        f"expected a scored record for every dataset prompt, got {sorted(by_tag)!r}"
    )
    faults = [f"{tag}: {why}" for tag in sorted(by_tag)
              for why in _record_faults(by_tag[tag], _QUESTIONS[tag])]
    assert not faults, f"expected well-formed scored records, found {faults!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
