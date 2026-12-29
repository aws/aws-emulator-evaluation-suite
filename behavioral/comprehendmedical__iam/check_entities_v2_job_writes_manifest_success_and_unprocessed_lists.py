"""entities-v2-job-writes-manifest-success-and-unprocessed-lists."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "entities-v2-job-writes-manifest-success-and-unprocessed-lists"
GROUP = "batch"
SERVICES = ["comprehendmedical", "iam"]

_UNTRUSTED = (
    "The provided IAM role does not trust Comprehend Medical service principle. "
    "See: https://docs.aws.amazon.com/comprehend-medical/latest/dev/textanalysis-batchapi.html#batch-iam"
)
_TERMINAL = {"COMPLETED", "PARTIAL_SUCCESS", "FAILED", "STOPPED"}
# A job id as the start call returns it: 32 lowercase hexadecimal characters.
_JOB_ID = re.compile(r"[0-9a-f]{32}")
# Two notes with content and one empty file, which the job lists as unprocessed.
_INPUTS = {
    "charts/dosing.txt": "Give amoxicillin 250 mg every eight hours.",
    "charts/history.txt": "History of asthma and seasonal allergies.",
    "charts/blank.txt": "",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _doc(statements: list[dict]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _status(cm, job_id: str) -> dict:
    return cm.describe_entities_detection_v2_job(JobId=job_id)["ComprehendMedicalAsyncJobProperties"]


def _settle(ctx, cm, job_id: str, cap_s: float) -> dict:
    """The job's properties once it reaches a terminal state, polled with backoff."""
    left = ctx.time_left()
    _budget_s = cap_s if left is None else max(30.0, min(cap_s, left - 90.0))
    deadline = time.monotonic() + _budget_s
    delay = 2.0
    props = _status(cm, job_id)
    while props["JobStatus"] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"job still {props['JobStatus']!r} after {_budget_s:.0f}s; expected a terminal state"
            )
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
        props = _status(cm, job_id)
    return props


def _halt_job(ctx, cm, job_id: str) -> None:
    """Stop the job if it still runs and wait for a terminal state, so its role and bucket outlive it."""
    status = _status(cm, job_id)["JobStatus"]
    if status not in _TERMINAL and status != "STOP_REQUESTED":
        cm.stop_entities_detection_v2_job(JobId=job_id)
    _settle(ctx, cm, job_id, 240.0)


def _json_objects(s3, bucket: str, prefix: str) -> list[dict]:
    docs = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            docs.append(json.loads(s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()))
    return docs


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch entities job run under its data access role writes, in its own output directory, a Manifest
    summary whose counts match the input, a success list naming each .out file, and an unprocessed list.
    """
    cm = ctx.client("comprehendmedical")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-cmman-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for key, text in _INPUTS.items():
        s3.put_object(Bucket=bucket, Key=key, Body=text.encode("utf-8"))

    role = ctx.unique_name("sim2real-xsvc-cmman-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_doc([{
            "Effect": "Allow", "Principal": {"Service": "comprehendmedical.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="job-data", PolicyDocument=_doc([
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
    ]))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="job-data"),
                             "NoSuchEntity"))

    # A new role is refused with the untrusted message until it reaches the service.
    job_id, delay = None, 2.0
    for attempt in range(10):
        try:
            job_id = cm.start_entities_detection_v2_job(
                InputDataConfig={"S3Bucket": bucket, "S3Key": "charts/"},
                OutputDataConfig={"S3Bucket": bucket, "S3Key": "analysis/"},
                DataAccessRoleArn=role_arn, LanguageCode="en", JobName=role,
            )["JobId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "InvalidRequestException" or err["Message"] != _UNTRUSTED:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    ctx.on_cleanup(lambda: _halt_job(ctx, cm, job_id))
    assert isinstance(job_id, str) and _JOB_ID.fullmatch(job_id), (
        f"the start returned JobId {job_id!r}, not 32 hexadecimal characters"
    )

    props = _settle(ctx, cm, job_id, 1500.0)
    assert props["JobStatus"] == "PARTIAL_SUCCESS", (
        f"a job with one empty input ended {props['JobStatus']!r}, expected PARTIAL_SUCCESS"
    )
    out_dir = props["OutputDataConfig"]["S3Key"]
    run_dir = f"{ctx.account}-EntitiesDetection-{job_id}"
    assert out_dir.startswith("analysis/") and out_dir.endswith(f"/{run_dir}/"), (
        f"the job's output directory is {out_dir!r}; expected one named after account, type and job id"
    )
    manifest_dir = f"{out_dir}Manifest_{run_dir}/"

    summary = json.loads(s3.get_object(Bucket=bucket, Key=f"{out_dir}Manifest")["Body"].read())["Summary"]
    processed = {k: v for k, v in _INPUTS.items() if v}
    expected = {
        "Status": "PARTIAL_SUCCESS",
        "JobType": "EntitiesDetection",
        "InputFileCount": len(_INPUTS),
        "SuccessfulFilesCount": len(processed),
        "UnprocessedFilesCount": len(_INPUTS) - len(processed),
        "TotalMeteredCharacters": sum(len(v) for v in processed.values()),
        "SuccessfulFilesListLocation": f"{manifest_dir}success/",
        "UnprocessedFilesListLocation": f"{manifest_dir}failed/",
        "InputDataConfiguration": {"Bucket": bucket, "Path": "charts/"},
        "OutputDataConfiguration": {"Bucket": bucket, "Path": out_dir},
        "FailedJobErrorMessage": props["Message"],
    }
    got = {k: summary.get(k) for k in expected}
    assert got == expected, f"the Manifest summary read {got!r}, expected {expected!r}"

    succeeded = [f for d in _json_objects(s3, bucket, f"{manifest_dir}success/") for f in d["Files"]]
    want_success = sorted(
        (k, f"{out_dir}{k.rsplit('/', 1)[1]}.out", len(v.encode("utf-8"))) for k, v in processed.items()
    )
    got_success = sorted((f["Input"], f["Output"], f["InputSize"]) for f in succeeded)
    assert got_success == want_success, f"the success list read {got_success!r}, expected {want_success!r}"

    failed = [f for d in _json_objects(s3, bucket, f"{manifest_dir}failed/") for f in d["Files"]]
    want_failed = [{
        "Input": "charts/blank.txt",
        "ErrorCode": "400",
        "ErrorMessage": "Input file is empty or does not contain valid content",
    }]
    assert failed == want_failed, f"the unprocessed list read {failed!r}, expected {want_failed!r}"

    dosing = json.loads(
        s3.get_object(Bucket=bucket, Key=f"{out_dir}dosing.txt.out")["Body"].read()
    )["Entities"]
    text = _INPUTS["charts/dosing.txt"]
    drug = [e for e in dosing if e["Category"] == "MEDICATION" and e["Text"] == "amoxicillin"]
    assert len(drug) == 1, f"the dosing note's .out held medication entities {dosing!r}"
    dosage = [a for a in drug[0].get("Attributes", []) if a["Type"] == "DOSAGE"]
    assert [text[a["BeginOffset"]:a["EndOffset"]] for a in dosage] == ["250 mg"], (
        f"amoxicillin carried DOSAGE attributes {dosage!r}, expected one spanning '250 mg'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
