"""stop-completed-batch-inference-job-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-completed-batch-inference-job-rejected"
GROUP = "state-machine"
SERVICES = ["bedrock"]

_MODEL = "amazon.titan-embed-text-v2:0"
# The smallest record count a batch inference job accepts for this model.
_RECORDS = 100
_FINAL = frozenset({"Completed", "PartiallyCompleted", "Failed", "Stopped", "Expired"})


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _status(bedrock, job_arn: str) -> str:
    return bedrock.get_model_invocation_job(jobIdentifier=job_arn)["status"]


def _wait_final(ctx, bedrock, job_arn: str, cap_s: float) -> str:
    """Poll the job until a terminal status, bounded by the run's remaining time."""
    deadline = time.monotonic() + max(5.0, min(cap_s, (ctx.time_left() or 900.0) - 30.0))
    seen = _status(bedrock, job_arn)
    while seen not in _FINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"batch job still {seen!r} when the wait ran out")
        time.sleep(2.0 if seen in ("Submitted", "Validating", "Scheduled") else 10.0)
        seen = _status(bedrock, job_arn)
    return seen


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-batch-stop-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _empty_and_delete() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_empty_and_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _service_role(ctx, iam, bucket: str) -> str:
    """A role Bedrock assumes for this account only, reading and writing this bucket alone."""
    name = ctx.unique_name("sim2real-batch-stop-")[:64]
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

    def _drop_role() -> None:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="bucket-io")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_role)
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-io", PolicyDocument=json.dumps(access))
    return arn


def _create_job(ctx, bedrock, role_arn: str, bucket: str) -> str:
    """Create the job, retrying only while the new role is not yet assumable by Bedrock."""
    request = {
        "jobName": ctx.unique_name("sim2real-batch-stop-"),
        "roleArn": role_arn,
        "modelId": _MODEL,
        "inputDataConfig": {"s3InputDataConfig": {"s3Uri": f"s3://{bucket}/in/records.jsonl"}},
        "outputDataConfig": {"s3OutputDataConfig": {"s3Uri": f"s3://{bucket}/out/"}},
        "tags": [{"key": "sim2real", "value": CHECK}],
    }
    for attempt in range(8):
        try:
            return bedrock.create_model_invocation_job(**request)["jobArn"]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "role" not in message.lower():
                raise
            if attempt == 7:
                raise
            # IAM propagation exposes no condition to poll; the bounded retry is what decides.
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _retire_job(ctx, bedrock, job_arn: str) -> None:
    """Stop the job if it still runs, then wait until it is terminal before its role goes."""
    try:
        if _status(bedrock, job_arn) not in _FINAL:
            bedrock.stop_model_invocation_job(jobIdentifier=job_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _wait_final(ctx, bedrock, job_arn, 300.0)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A batch inference job that ran to Completed cannot be stopped: the stop is refused with
    its own code and message, and the job and its written output stay as they were.
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = _bucket(ctx, s3)
    lines = "\n".join(
        json.dumps({
            "recordId": f"R{n:05d}",
            "modelInput": {"inputText": f"Inventory line {n}: one blue widget.", "dimensions": 256},
        })
        for n in range(_RECORDS)
    )
    s3.put_object(Bucket=bucket, Key="in/records.jsonl", Body=lines.encode())
    role_arn = _service_role(ctx, iam, bucket)

    job_arn = _create_job(ctx, bedrock, role_arn, bucket)
    ctx.on_cleanup(lambda arn=job_arn: _retire_job(ctx, bedrock, arn))
    job_id = job_arn.rsplit("/", 1)[1]

    ended = _wait_final(ctx, bedrock, job_arn, 1500.0)
    assert ended == "Completed", f"the batch job ended {ended!r}, not Completed"

    def _outputs() -> list[str]:
        pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=f"out/{job_id}/")
        return sorted(o["Key"] for page in pages for o in page.get("Contents", []))

    written = _outputs()
    assert f"out/{job_id}/records.jsonl.out" in written, (
        f"the completed job wrote {written!r}, without the records output"
    )

    code, message = _refusal(lambda: bedrock.stop_model_invocation_job(jobIdentifier=job_arn))
    assert code == "ValidationException", f"stopping the Completed job gave code {code!r}"
    prefix = "Job with ARN "
    suffix = " is not in a stoppable state. State was: Completed"
    assert message.startswith(prefix) and message.endswith(suffix), (
        f"stopping the Completed job gave message {message!r}, not '{prefix}<arn>{suffix}'"
    )
    assert job_id in message[len(prefix) : -len(suffix)], (
        f"the refusal {message!r} does not name the completed job's id"
    )

    after = _status(bedrock, job_arn)
    assert after == "Completed", f"after the refused stop the job reads {after!r}, not Completed"
    assert _outputs() == written, f"the refused stop changed the job's output to {_outputs()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
