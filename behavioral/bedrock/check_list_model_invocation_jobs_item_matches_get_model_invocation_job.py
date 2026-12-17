"""list-model-invocation-jobs-item-matches-get-model-invocation-job."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-model-invocation-jobs-item-matches-get-model-invocation-job"
GROUP = "consistency"
SERVICES = ["bedrock"]

# Titan Text Embeddings V2 serves batch inference in-Region; its fixed minimum is 100 records.
_MODEL_ID = "amazon.titan-embed-text-v2:0"
_RECORDS = 100
_TAG = [{"key": "sim2real", "value": CHECK}]
_TERMINAL = ("Stopped", "Completed", "PartiallyCompleted", "Failed", "Expired")


def _check_arn(ctx, arn, kind: str) -> None:
    """Assert ``arn`` names a {kind} in the caller's own account and Region."""
    pattern = rf"^arn:aws:bedrock:{re.escape(ctx.region)}:{ctx.account}:{kind}/[a-z0-9]{{12}}$"
    assert isinstance(arn, str) and re.fullmatch(pattern, arn), (
        f"the returned {kind} ARN does not have the {kind} ARN shape for this account and Region"
    )


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-mij-rel-").lower()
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
    name = ctx.unique_name("sim2real-mij-rel-role-")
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
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": ["s3:PutObject"],
             "Resource": [f"arn:aws:s3:::{bucket}/results/*"]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="batch-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="batch-io"))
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
    """Stop the job; a job already gone or already terminal needs nothing else."""
    try:
        bedrock.stop_model_invocation_job(jobIdentifier=arn)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceNotFoundException":
            return
        if code == "ValidationException":
            if bedrock.get_model_invocation_job(jobIdentifier=arn)["status"] in _TERMINAL + ("Stopping",):
                return
        raise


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
    for page in bedrock.get_paginator("list_model_invocation_jobs").paginate(nameContains=name):
        out.extend(page["invocationJobSummaries"])
    return out


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stopped batch inference job's ListModelInvocationJobs entry carries the same value as
    GetModelInvocationJob for every field it holds, and both echo the request that created it.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListModelInvocationJobs.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/batch-inference-supported.html
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    body = "\n".join(
        json.dumps({"recordId": f"R{i:04d}", "modelInput": {"inputText": f"line number {i}"}})
        for i in range(_RECORDS)
    )
    s3.put_object(Bucket=bucket, Key="in/records.jsonl", Body=body.encode())
    role_arn = _make_role(ctx, iam, bucket)

    job_name = ctx.unique_name("sim2real-mij-rel-")
    token = ctx.unique_name("tok-").replace("_", "-")
    model_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_MODEL_ID}"
    in_cfg = {"s3InputDataConfig": {"s3Uri": f"s3://{bucket}/in/records.jsonl"}}
    out_cfg = {"s3OutputDataConfig": {"s3Uri": f"s3://{bucket}/results/"}}

    job_arn = _submit(lambda: bedrock.create_model_invocation_job(
        jobName=job_name, roleArn=role_arn, clientRequestToken=token, modelId=model_arn,
        inputDataConfig=in_cfg, outputDataConfig=out_cfg, timeoutDurationInHours=24, tags=_TAG,
    ))["jobArn"]
    ctx.on_cleanup(lambda a=job_arn: _halt(bedrock, a))
    _check_arn(ctx, job_arn, "model-invocation-job")

    bedrock.stop_model_invocation_job(jobIdentifier=job_arn)
    got = _wait(
        lambda: bedrock.get_model_invocation_job(jobIdentifier=job_arn),
        lambda r: r["status"] == "Stopped", "the job reaching Stopped", ctx.time_left() - 120,
    )
    got = {k: v for k, v in got.items() if k != "ResponseMetadata"}

    def _agrees(items):
        own = [s for s in items if s["jobArn"] == job_arn]
        return len(own) == 1 and all(got.get(k) == v for k, v in own[0].items())

    items = _wait(lambda: _listed(bedrock, job_name), _agrees,
                  "the listed entry agreeing with GetModelInvocationJob", 180)
    item = next(s for s in items if s["jobArn"] == job_arn)

    for field in ("jobArn", "jobName", "modelId", "roleArn", "status", "submitTime",
                  "lastModifiedTime", "inputDataConfig", "outputDataConfig", "timeoutDurationInHours",
                  "jobExpirationTime", "modelInvocationType", "totalRecordCount"):
        assert field in item, f"the listed entry lacks {field!r}; it has {sorted(item)!r}"
        assert item[field] == got.get(field), (
            f"{field}: list has {item[field]!r}, get has {got.get(field)!r}"
        )
    mismatched = {k: (v, got.get(k)) for k, v in item.items() if got.get(k) != v}
    assert mismatched == {}, f"listed fields differ from GetModelInvocationJob: {mismatched!r}"

    expected = {
        "jobName": job_name, "roleArn": role_arn, "modelId": model_arn,
        # Bedrock records the bucket owner, the caller's own account, beside each S3 URI.
        "inputDataConfig": {"s3InputDataConfig": {
            **in_cfg["s3InputDataConfig"], "s3BucketOwner": ctx.account}},
        "outputDataConfig": {"s3OutputDataConfig": {
            **out_cfg["s3OutputDataConfig"], "s3BucketOwner": ctx.account}},
        "timeoutDurationInHours": 24, "status": "Stopped",
    }
    echoed = {k: item[k] for k in expected}
    assert echoed == expected, f"the job echoes {echoed!r}, expected {expected!r}"
    assert got.get("clientRequestToken") == token, (
        f"GetModelInvocationJob returned clientRequestToken {got.get('clientRequestToken')!r}, "
        f"expected the token the job was created with"
    )
    count = item["totalRecordCount"]
    assert isinstance(count, int) and not isinstance(count, bool) and count >= 0, (
        f"totalRecordCount is {count!r}, expected a non-negative integer"
    )
    assert isinstance(item["jobExpirationTime"], datetime), (
        f"jobExpirationTime is {item['jobExpirationTime']!r}, expected a timestamp"
    )
    assert item["jobExpirationTime"] > item["submitTime"], (
        f"jobExpirationTime {item['jobExpirationTime']!r} is not after submitTime {item['submitTime']!r}"
    )
    assert item["modelInvocationType"] in ("InvokeModel", "Converse"), (
        f"modelInvocationType is {item['modelInvocationType']!r}, expected InvokeModel or Converse"
    )
    assert item["submitTime"] <= item["lastModifiedTime"], (
        f"submitTime {item['submitTime']!r} is after lastModifiedTime {item['lastModifiedTime']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
