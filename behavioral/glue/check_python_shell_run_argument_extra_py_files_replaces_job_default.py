"""python-shell-run-argument-extra-py-files-replaces-job-default."""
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

CHECK = "python-shell-run-argument-extra-py-files-replaces-job-default"
GROUP = "job"
SERVICES = ["glue"]

_DONE = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR", "EXPIRED")
_WHEEL_NAME = "cohortmark-2.0.0-py3-none-any.whl"

_LIB_SRC = 'MARK = "{mark}"\n'

_JOB_SCRIPT = '''import json
import sys

import boto3
import cohortmark


def opt(name):
    return sys.argv[sys.argv.index("--" + name) + 1]


client = boto3.client("s3", region_name=opt("region_name"))
payload = json.dumps({"mark": cohortmark.MARK}).encode()
client.put_object(Bucket=opt("bucket_name"), Key=opt("result_key"), Body=payload)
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


def _build_wheel(mark: str) -> bytes:
    """The ``cohortmark`` wheel, whose module exposes ``MARK``."""
    meta_dir = "cohortmark-2.0.0.dist-info"
    entries = {
        "cohortmark/__init__.py": _LIB_SRC.format(mark=mark).encode(),
        f"{meta_dir}/METADATA": b"Metadata-Version: 2.1\nName: cohortmark\nVersion: 2.0.0\n",
        f"{meta_dir}/WHEEL": b"Wheel-Version: 1.0\nGenerator: handwritten\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    lines = []
    for name, blob in entries.items():
        sha = base64.urlsafe_b64encode(hashlib.sha256(blob).digest()).rstrip(b"=").decode()
        lines.append(f"{name},sha256={sha},{len(blob)}")
    lines.append(f"{meta_dir}/RECORD,,")
    entries[f"{meta_dir}/RECORD"] = ("\n".join(lines) + "\n").encode()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, blob in entries.items():
            zf.writestr(name, blob)
    return out.getvalue()


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, name: str, inline: str) -> None:
    steps = (
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=inline),
        lambda: iam.detach_role_policy(
            RoleName=name, PolicyArn="arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
        ),
        lambda: iam.delete_role(RoleName=name),
    )
    for step in steps:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _finish(glue, job: str, run_id: str, budget_s: float = 240.0) -> None:
    """Stop a run still in progress, then wait for its terminal state."""
    state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]
    if state not in _DONE:
        glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while state not in _DONE:
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {state!r} after {budget_s:.0f}s of cleanup")
        time.sleep(pause)
        pause = min(10.0, pause * 1.5)
        state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]


def _forget_streams(logs, run_id: str) -> None:
    for group in ("/aws-glue/python-jobs/output", "/aws-glue/python-jobs/error"):
        try:
            found = logs.describe_log_streams(logGroupName=group, logStreamNamePrefix=run_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                continue
            raise
        for stream in found["logStreams"]:
            try:
                logs.delete_log_stream(logGroupName=group, logStreamName=stream["logStreamName"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise


def _run_to_end(ctx, glue, logs, job: str, arguments: dict) -> dict:
    """Start a run (retrying while the new role propagates), wait for it to end, return it."""
    for attempt in range(8):
        try:
            run_id = glue.start_job_run(JobName=job, Arguments=arguments)["JobRunId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(2.0 * (attempt + 1))
    ctx.on_cleanup(lambda rid=run_id: _forget_streams(logs, rid))
    ctx.on_cleanup(lambda rid=run_id: _finish(glue, job, rid))
    left = ctx.time_left() or 900.0
    budget_s = max(120.0, min(600.0, (left - 150.0) / 2))
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        job_run = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]
        if job_run["JobRunState"] in _DONE:
            return job_run
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {job_run['JobRunState']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _read_mark(s3, bucket: str, key: str) -> dict:
    return json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "depends:aws-managed-policy:AWSGlueServiceRole",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """--extra-py-files passed to StartJobRun replaces the job's default library for that run only:
    the run imports the run-level wheel, and a later run without it imports the job's default.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_StartJobRun.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-pyshovr-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    default_mark = f"default-{uuid.uuid4().hex[:12]}"
    override_mark = f"override-{uuid.uuid4().hex[:12]}"
    s3.put_object(Bucket=bucket, Key=f"jobdefault/{_WHEEL_NAME}", Body=_build_wheel(default_mark))
    s3.put_object(Bucket=bucket, Key=f"perrun/{_WHEEL_NAME}", Body=_build_wheel(override_mark))
    s3.put_object(Bucket=bucket, Key="code/entry.py", Body=_JOB_SCRIPT.encode())

    role_name = ctx.unique_name("sim2real-pyshovr-role-")
    inline = "job-bucket-access"
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role_name, inline))
    iam.attach_role_policy(
        RoleName=role_name, PolicyArn="arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
    )
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=inline,
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
                    {
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:PutObject"],
                        "Resource": f"arn:aws:s3:::{bucket}/*",
                    },
                ],
            }
        ),
    )

    job = ctx.unique_name("sim2real-pyshovr-job-")
    default_lib = f"s3://{bucket}/jobdefault/{_WHEEL_NAME}"
    run_lib = f"s3://{bucket}/perrun/{_WHEEL_NAME}"
    # IAM propagation exposes no condition to poll: retry the first use of the new role, bounded.
    for attempt in range(8):
        try:
            glue.create_job(
                Name=job,
                Role=role_arn,
                Command={
                    "Name": "pythonshell",
                    "PythonVersion": "3.9",
                    "ScriptLocation": f"s3://{bucket}/code/entry.py",
                },
                DefaultArguments={"--extra-py-files": default_lib},
                MaxCapacity=0.0625,
                MaxRetries=0,
                # The second run may start while the finished first still holds its run slot.
                ExecutionProperty={"MaxConcurrentRuns": 2},
                Timeout=10,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(2.0 * (attempt + 1))
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))
    time.sleep(8.0)  # fixed-wait: IAM role propagation before Glue assumes it for the first run

    common = {"--bucket_name": bucket, "--region_name": ctx.region}
    overridden = _run_to_end(
        ctx, glue, logs, job, {**common, "--result_key": "out/override.json", "--extra-py-files": run_lib}
    )
    assert overridden["JobRunState"] == "SUCCEEDED", (
        f"the run with a run-level library ended {overridden['JobRunState']!r}: "
        f"{overridden.get('ErrorMessage')!r}"
    )
    assert overridden["Arguments"].get("--extra-py-files") == run_lib, (
        f"GetJobRun Arguments were {overridden['Arguments']!r}, expected --extra-py-files={run_lib!r}"
    )
    first = _read_mark(s3, bucket, "out/override.json")
    assert first == {"mark": override_mark}, (
        f"the run imported {first!r}, expected the run-level wheel's {override_mark!r} "
        f"rather than the job default's {default_mark!r}"
    )

    stored = glue.get_job(JobName=job)["Job"]["DefaultArguments"]
    assert stored.get("--extra-py-files") == default_lib, (
        f"after the run the job's DefaultArguments were {stored!r}, expected the default library kept"
    )

    plain = _run_to_end(ctx, glue, logs, job, {**common, "--result_key": "out/default.json"})
    assert plain["JobRunState"] == "SUCCEEDED", (
        f"the run without a run-level library ended {plain['JobRunState']!r}: {plain.get('ErrorMessage')!r}"
    )
    second = _read_mark(s3, bucket, "out/default.json")
    assert second == {"mark": default_mark}, (
        f"the run without an override imported {second!r}, expected the job default's {default_mark!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
