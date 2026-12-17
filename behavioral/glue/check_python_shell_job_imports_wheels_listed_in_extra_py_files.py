"""python-shell-job-imports-wheels-listed-in-extra-py-files."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "python-shell-job-imports-wheels-listed-in-extra-py-files"
GROUP = "job"
SERVICES = ["glue"]

_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR", "EXPIRED")

_FOLD_SRC = '''import hashlib

SALT = "{salt}"


def fold(text):
    return hashlib.sha256((SALT + text).encode()).hexdigest()
'''

_STAMP_SRC = '''TAG = "{tag}"


def stamp(digest):
    return TAG + ":" + digest[:24]
'''

_SCRIPT = '''import json
import sys

import boto3
import ledgerfold
import ledgerstamp


def arg(name):
    return sys.argv[sys.argv.index("--" + name) + 1]


body = {"stamped": ledgerstamp.stamp(ledgerfold.fold(arg("nonce")))}
s3 = boto3.client("s3", region_name=arg("out_region"))
s3.put_object(Bucket=arg("out_bucket"), Key="out/result.json", Body=json.dumps(body).encode())
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wheel(dist: str, source: str) -> bytes:
    """A pure-Python wheel holding package ``dist`` whose ``__init__`` is ``source``."""
    info = f"{dist}-1.0.0.dist-info"
    files = {
        f"{dist}/__init__.py": source.encode(),
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {dist}\nVersion: 1.0.0\n".encode(),
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: handwritten\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    record = []
    for path, data in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        record.append(f"{path},sha256={digest},{len(data)}")
    record.append(f"{info}/RECORD,,")
    files[f"{info}/RECORD"] = ("\n".join(record) + "\n").encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in files.items():
            zf.writestr(path, data)
    return buf.getvalue()


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, name: str, policy: str) -> None:
    for call in (
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy),
        lambda: iam.detach_role_policy(
            RoleName=name, PolicyArn="arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
        ),
        lambda: iam.delete_role(RoleName=name),
    ):
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _settle_run(glue, job: str, run_id: str, budget_s: float = 240.0) -> None:
    """Stop the run if it is still going and wait until it reaches a terminal state."""
    state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]
    if state not in _TERMINAL:
        glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while state not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job run still {state!r} after {budget_s:.0f}s of cleanup")
        time.sleep(pause)
        pause = min(10.0, pause * 1.5)
        state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]


def _drop_run_streams(logs, run_id: str) -> None:
    for group in ("/aws-glue/python-jobs/output", "/aws-glue/python-jobs/error"):
        try:
            streams = logs.describe_log_streams(logGroupName=group, logStreamNamePrefix=run_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                continue
            raise
        for stream in streams["logStreams"]:
            try:
                logs.delete_log_stream(logGroupName=group, logStreamName=stream["logStreamName"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "depends:aws-managed-policy:AWSGlueServiceRole",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A Python shell job given two .whl files in --extra-py-files imports both packages, and the
    value its script writes is what their code computes from the run's argument.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/add-job-python.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-pyshwhl-").lower()
    params = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    salt = uuid.uuid4().hex
    tag = uuid.uuid4().hex[:12]
    fold_key = "libs/ledgerfold-1.0.0-py3-none-any.whl"
    stamp_key = "libs/ledgerstamp-1.0.0-py3-none-any.whl"
    s3.put_object(Bucket=bucket, Key=fold_key, Body=_wheel("ledgerfold", _FOLD_SRC.format(salt=salt)))
    s3.put_object(Bucket=bucket, Key=stamp_key, Body=_wheel("ledgerstamp", _STAMP_SRC.format(tag=tag)))
    s3.put_object(Bucket=bucket, Key="scripts/main.py", Body=_SCRIPT.encode())

    role = ctx.unique_name("sim2real-pyshwhl-role-")
    policy = "own-bucket"
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role, policy))
    iam.attach_role_policy(
        RoleName=role, PolicyArn="arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
    )
    bucket_arn = f"arn:aws:s3:::{bucket}"
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": bucket_arn},
                    {
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:PutObject"],
                        "Resource": f"{bucket_arn}/*",
                    },
                ],
            }
        ),
    )

    job = ctx.unique_name("sim2real-pyshwhl-job-")
    extra = f"s3://{bucket}/{fold_key},s3://{bucket}/{stamp_key}"
    # IAM propagation exposes no condition to poll: retry the first use of the new role, bounded.
    for attempt in range(8):
        try:
            glue.create_job(
                Name=job,
                Role=role_arn,
                Command={
                    "Name": "pythonshell",
                    "PythonVersion": "3.9",
                    "ScriptLocation": f"s3://{bucket}/scripts/main.py",
                },
                DefaultArguments={"--extra-py-files": extra},
                MaxCapacity=0.0625,
                MaxRetries=0,
                Timeout=10,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(2.0 * (attempt + 1))
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    stored = glue.get_job(JobName=job)["Job"]
    assert stored["DefaultArguments"].get("--extra-py-files") == extra, (
        f"GetJob DefaultArguments were {stored['DefaultArguments']!r}, expected --extra-py-files={extra!r}"
    )

    nonce = uuid.uuid4().hex
    time.sleep(8.0)  # fixed-wait: IAM role propagation before Glue assumes it for the run
    for attempt in range(8):
        try:
            run_id = glue.start_job_run(
                JobName=job,
                Arguments={"--nonce": nonce, "--out_bucket": bucket, "--out_region": ctx.region},
            )["JobRunId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(2.0 * (attempt + 1))
    ctx.on_cleanup(lambda: _drop_run_streams(logs, run_id))
    ctx.on_cleanup(lambda: _settle_run(glue, job, run_id))

    left = ctx.time_left() or 900.0
    budget_s = max(120.0, min(900.0, left - 120.0))
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        job_run = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]
        if job_run["JobRunState"] in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"job run still {job_run['JobRunState']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)
    assert job_run["JobRunState"] == "SUCCEEDED", (
        f"job run ended {job_run['JobRunState']!r}: {job_run.get('ErrorMessage')!r}"
    )

    fold = hashlib.sha256((salt + nonce).encode()).hexdigest()
    want = {"stamped": f"{tag}:{fold[:24]}"}
    got = json.loads(s3.get_object(Bucket=bucket, Key="out/result.json")["Body"].read())
    assert got == want, f"the job wrote {got!r}, expected {want!r} from the two wheels' code"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
