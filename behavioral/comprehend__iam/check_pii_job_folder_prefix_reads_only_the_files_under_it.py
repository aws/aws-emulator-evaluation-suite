"""pii-job-folder-prefix-reads-only-the-files-under-it."""

from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pii-job-folder-prefix-reads-only-the-files-under-it"
GROUP = "async-analysis"
SERVICES = ["comprehend", "iam"]

_JOB_WAIT_S = 1500.0
_CLEANUP_WAIT_S = 240.0
_ACTIVE = ("SUBMITTED", "IN_PROGRESS", "STOP_REQUESTED")
# Two files sit under the input prefix "inbox/claims/"; the third key shares its leading
# characters but not the folder, and holds PII too, so reading it would show in the output.
_IN_PREFIX = {
    "inbox/claims/north.txt": "Claimant email: lee.wong@example.com, SSN 234-56-7890.",
    "inbox/claims/south.txt": "Adjuster SSN 345-67-8901, reachable at ana.silva@example.org.",
}
_OUTSIDE = {"inbox/claims.txt": "Forward to omar.haddad@example.net, SSN 456-78-9012."}


def _ignore_gone(undo, *gone_codes):
    """Run a delete; only the resource's own not-found codes mean it was already gone."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone_codes:
            raise


def _deadline(ctx, cap_s):
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 10.0))
    return time.monotonic() + budget


def _job_props(comprehend, job_id):
    return comprehend.describe_pii_entities_detection_job(JobId=job_id)[
        "PiiEntitiesDetectionJobProperties"
    ]


def _until_done(ctx, comprehend, job_id, cap_s):
    """Read the job until it leaves its active states; fail loudly if the wait expires."""
    end = _deadline(ctx, cap_s)
    nap = 2.0
    while True:
        props = _job_props(comprehend, job_id)
        if props["JobStatus"] not in _ACTIVE:
            return props
        if time.monotonic() >= end:
            raise AssertionError(f"job {props['JobStatus']!r} still active when the wait expired")
        # poll-interval: an analysis job takes minutes; back off from 2 s to 20 s
        time.sleep(min(nap, max(0.0, end - time.monotonic())))
        nap = min(nap * 2, 20.0)


def _wind_down(ctx, comprehend, job_id):
    """A job still running is stopped and waited out, so its role is deleted only after it."""
    if _job_props(comprehend, job_id)["JobStatus"] in ("SUBMITTED", "IN_PROGRESS"):
        _ignore_gone(
            lambda: comprehend.stop_pii_entities_detection_job(JobId=job_id),
            "JobNotFoundException",
        )
    _until_done(ctx, comprehend, job_id, _CLEANUP_WAIT_S)


def _drop_bucket(s3, bucket):
    def undo():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    _ignore_gone(undo, "NoSuchBucket")


def _drop_role(iam, role, policy):
    _ignore_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")
    _ignore_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")


def _start_with_new_role(comprehend, request):
    """Start the job; a role IAM has not propagated yet draws InvalidRequestException, so retry."""
    for attempt in range(8):
        try:
            return comprehend.start_pii_entities_detection_job(**request)["JobId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            # no API reports when a new role becomes assumable; wait a little longer each time
            time.sleep(min(2 ** (attempt + 1), 30))
    raise AssertionError("unreachable")


def _record_files(body):
    """The input file each output record names, and the record per file."""
    found = {}
    for raw in body.splitlines():
        if raw.strip():
            record = json.loads(raw)
            found[record["File"]] = record
    return found


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An input S3Uri naming a folder prefix makes the PII job read every file under it, through
    its data access role, and not a key beside the folder that shares its leading characters.

    Reference: https://docs.aws.amazon.com/comprehend/latest/APIReference/API_InputDataConfig.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    comprehend = ctx.client("comprehend")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-piipfx-").lower()
    role = ctx.unique_name("sim2real-xsvc-piipfx-")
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
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r, "inbox-io"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole answered an ARN that does not name the new role: {role_arn!r}"
    )
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    iam.put_role_policy(
        RoleName=role,
        PolicyName="inbox-io",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": bucket_arn},
                    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"{bucket_arn}/inbox/*"},
                    {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"{bucket_arn}/scan/*"},
                ],
            }
        ),
    )

    request = {"Bucket": bucket}
    # S3 refuses a LocationConstraint only in us-east-1
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    for key, text in {**_IN_PREFIX, **_OUTSIDE}.items():
        s3.put_object(Bucket=bucket, Key=key, Body=text.encode("utf-8"))

    # fixed-wait: IAM reports no moment a new role policy takes effect, and a job started before
    # it does fails in the background; the start below also retries an unassumable role
    time.sleep(15)

    job_id = _start_with_new_role(
        comprehend,
        {
            "InputDataConfig": {
                "S3Uri": f"s3://{bucket}/inbox/claims/",
                "InputFormat": "ONE_DOC_PER_FILE",
            },
            "OutputDataConfig": {"S3Uri": f"s3://{bucket}/scan/"},
            "Mode": "ONLY_OFFSETS",
            "DataAccessRoleArn": role_arn,
            "JobName": ctx.unique_name("sim2real-piipfx-"),
            "LanguageCode": "en",
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        },
    )
    ctx.on_cleanup(lambda j=job_id: _wind_down(ctx, comprehend, j))
    assert re.fullmatch(r"[0-9a-f]{32}", job_id), f"JobId is not 32 hex characters: {job_id!r}"

    final = _until_done(ctx, comprehend, job_id, _JOB_WAIT_S)
    assert final["JobStatus"] == "COMPLETED", (
        f"job ended {final['JobStatus']!r} with message {final.get('Message')!r}"
    )
    out = urlparse(final["OutputDataConfig"]["S3Uri"])
    assert out.scheme == "s3" and out.netloc == bucket, f"output went to {out.geturl()!r}"
    prefix = out.path.lstrip("/")
    keys = sorted(
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
        for obj in page.get("Contents", [])
    )
    out_keys = [k for k in keys if k.endswith(".out")]
    names = sorted(k.rsplit("/", 1)[1] for k in out_keys)
    expected_names = sorted(k.rsplit("/", 1)[1] + ".out" for k in _IN_PREFIX)
    assert names == expected_names, (
        f"output files under {prefix!r} are {names!r}, expected {expected_names!r}"
    )

    files = {}
    for key in out_keys:
        files.update(_record_files(s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()))
    expected_files = sorted(k.rsplit("/", 1)[1] for k in _IN_PREFIX)
    assert sorted(files) == expected_files, (
        f"records name input files {sorted(files)!r}, expected {expected_files!r}"
    )
    for key, text in _IN_PREFIX.items():
        record = files[key.rsplit("/", 1)[1]]
        types = sorted({e["Type"] for e in record["Entities"]})
        assert {"EMAIL", "SSN"} <= set(types), f"{key}: entity types {types!r} lack EMAIL or SSN"
        spans = {text[e["BeginOffset"]:e["EndOffset"]] for e in record["Entities"]}
        ssn = re.search(r"\d{3}-\d{2}-\d{4}", text).group(0)
        assert ssn in spans, f"{key}: offsets slice {sorted(spans)!r}, not the SSN {ssn!r}"
        email = re.search(r"[\w.]+@\w+(?:\.\w+)+", text).group(0)
        email_spans = sorted(
            text[e["BeginOffset"]:e["EndOffset"]] for e in record["Entities"] if e["Type"] == "EMAIL"
        )
        assert email_spans == [email], (
            f"{key}: EMAIL offsets slice {email_spans!r}, expected exactly the address {email!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
