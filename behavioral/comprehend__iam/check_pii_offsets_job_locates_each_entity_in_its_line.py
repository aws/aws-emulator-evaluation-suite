"""pii-offsets-job-locates-each-entity-in-its-line."""

from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pii-offsets-job-locates-each-entity-in-its-line"
GROUP = "async-analysis"
SERVICES = ["comprehend", "iam"]

_RUN_WAIT_S = 1500.0
_SETTLE_WAIT_S = 240.0
_RUNNING = ("SUBMITTED", "IN_PROGRESS", "STOP_REQUESTED")
_INPUT_KEY = "source/records.txt"
# Each line carries one email and one SSN at a different position, so an offset taken from the
# wrong line or the wrong document start cannot land on the value.
_LINES = [
    "Please write to jane.doe@example.com about the order; her SSN is 123-45-6789.",
    "Record 2: SSN 987-65-4320 belongs to the customer reachable at carlos.salazar@example.net today.",
    "Our auditor, whose SSN is 321-54-9876, signs mail as mary.major@example.org.",
]
_EXPECTED = [
    {("EMAIL", "jane.doe@example.com"), ("SSN", "123-45-6789")},
    {("SSN", "987-65-4320"), ("EMAIL", "carlos.salazar@example.net")},
    {("SSN", "321-54-9876"), ("EMAIL", "mary.major@example.org")},
]


def _undo_unless_gone(undo, *gone_codes):
    """Run a delete, treating only the resource's own not-found codes as already deleted."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone_codes:
            raise


def _wait_cap(ctx, wanted_s):
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 10.0))


def _poll_job(ctx, comprehend, job_id, wanted_s):
    """Describe the job until it is no longer running; raise if the wait runs out first."""
    deadline = time.monotonic() + _wait_cap(ctx, wanted_s)
    pause = 2.0
    while True:
        props = comprehend.describe_pii_entities_detection_job(JobId=job_id)[
            "PiiEntitiesDetectionJobProperties"
        ]
        if props["JobStatus"] not in _RUNNING:
            return props
        if time.monotonic() >= deadline:
            raise AssertionError(f"PII job still {props['JobStatus']!r} when the wait ended")
        # poll-interval: an analysis job runs for minutes; back off from 2 s up to 20 s
        time.sleep(min(pause, max(0.0, deadline - time.monotonic())))
        pause = min(pause * 2, 20.0)


def _finish_job(ctx, comprehend, job_id):
    """Stop a job still running and wait for its end, so the role it uses outlives it."""
    status = comprehend.describe_pii_entities_detection_job(JobId=job_id)[
        "PiiEntitiesDetectionJobProperties"
    ]["JobStatus"]
    if status in ("SUBMITTED", "IN_PROGRESS"):
        _undo_unless_gone(
            lambda: comprehend.stop_pii_entities_detection_job(JobId=job_id),
            "JobNotFoundException",
        )
    _poll_job(ctx, comprehend, job_id, _SETTLE_WAIT_S)


def _empty_bucket_and_delete(s3, bucket):
    def undo():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    _undo_unless_gone(undo, "NoSuchBucket")


def _remove_role(iam, role, policy):
    _undo_unless_gone(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity"
    )
    _undo_unless_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")


def _start_once_role_is_usable(comprehend, request):
    """Start the job, retrying the refusal a newly created role draws until IAM propagates it."""
    for attempt in range(8):
        try:
            return comprehend.start_pii_entities_detection_job(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            # IAM offers no readiness signal for a new role; back off before the next start
            time.sleep(min(2 ** (attempt + 1), 30))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PII job in ONLY_OFFSETS mode, reading through its data access role, writes for every input
    line the type, a score in (0, 1] and the character offsets that slice that line's email and SSN.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/how-pii.html
    Reference: https://docs.aws.amazon.com/comprehend/latest/APIReference/API_StartPiiEntitiesDetectionJob.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-piioff-").lower()
    role = ctx.unique_name("sim2real-xsvc-piioff-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "comprehend.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _remove_role(iam, r, "bucket-read-write"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape for the role it named: {role_arn!r}"
    )
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": bucket_arn},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"{bucket_arn}/source/*"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"{bucket_arn}/results/*"},
        ],
    }
    iam.put_role_policy(
        RoleName=role, PolicyName="bucket-read-write", PolicyDocument=json.dumps(access)
    )

    create = {"Bucket": bucket}
    # every Region but us-east-1 takes its own name as the LocationConstraint
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _empty_bucket_and_delete(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_object(Bucket=bucket, Key=_INPUT_KEY, Body="\n".join(_LINES).encode("utf-8") + b"\n")

    # fixed-wait: IAM reports no moment a new role policy takes effect, and a job started before
    # it does fails in the background; the start below also retries an unassumable role
    time.sleep(15)

    started = _start_once_role_is_usable(
        comprehend,
        {
            "InputDataConfig": {
                "S3Uri": f"s3://{bucket}/{_INPUT_KEY}",
                "InputFormat": "ONE_DOC_PER_LINE",
            },
            "OutputDataConfig": {"S3Uri": f"s3://{bucket}/results/"},
            "Mode": "ONLY_OFFSETS",
            "DataAccessRoleArn": role_arn,
            "JobName": ctx.unique_name("sim2real-piioff-"),
            "LanguageCode": "en",
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        },
    )
    job_id = started["JobId"]
    ctx.on_cleanup(lambda j=job_id: _finish_job(ctx, comprehend, j))
    assert re.fullmatch(r"[0-9a-f]{32}", job_id), f"JobId is not 32 hex characters: {job_id!r}"

    final = _poll_job(ctx, comprehend, job_id, _RUN_WAIT_S)
    assert final["JobStatus"] == "COMPLETED", (
        f"PII job ended {final['JobStatus']!r} with message {final.get('Message')!r}"
    )
    assert final["Mode"] == "ONLY_OFFSETS", f"described Mode is {final.get('Mode')!r}"

    out = urlparse(final["OutputDataConfig"]["S3Uri"])
    assert out.scheme == "s3" and out.netloc == bucket, (
        f"described output location {out.geturl()!r} is not in the job's bucket"
    )
    prefix = out.path.lstrip("/")
    assert prefix.startswith("results/") and job_id in prefix, (
        f"output prefix {prefix!r} is not under results/ for this job"
    )
    keys = [
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
        for obj in page.get("Contents", [])
    ]
    result_keys = [k for k in keys if k.endswith("/records.txt.out")]
    assert len(result_keys) == 1, f"expected one records.txt.out under {prefix!r}, found {keys!r}"
    body = s3.get_object(Bucket=bucket, Key=result_keys[0])["Body"].read().decode("utf-8")

    by_line = {}
    for raw in body.splitlines():
        if raw.strip():
            record = json.loads(raw)
            by_line[int(record["Line"])] = record
    assert sorted(by_line) == list(range(len(_LINES))), (
        f"result records cover lines {sorted(by_line)!r}, not 0..{len(_LINES) - 1}"
    )
    for n, line in enumerate(_LINES):
        entities = by_line[n]["Entities"]
        sliced = set()
        for ent in entities:
            begin, end = ent["BeginOffset"], ent["EndOffset"]
            assert 0 <= begin < end <= len(line), (
                f"line {n}: offsets {begin}..{end} fall outside a {len(line)}-character line"
            )
            assert 0.0 < ent["Score"] <= 1.0, f"line {n}: score {ent['Score']!r} outside (0, 1]"
            sliced.add((ent["Type"], line[begin:end]))
        assert _EXPECTED[n] <= sliced, (
            f"line {n}: offsets slice {sorted(sliced)!r}, missing {sorted(_EXPECTED[n] - sliced)!r}"
        )
        assert all("Text" not in ent for ent in entities), (
            f"line {n}: an ONLY_OFFSETS record carried entity text: {entities!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
