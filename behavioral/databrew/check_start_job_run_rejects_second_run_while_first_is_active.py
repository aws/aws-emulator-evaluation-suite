"""start-job-run-rejects-second-run-while-first-is-active."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-job-run-rejects-second-run-while-first-is-active"
GROUP = "job-runs"
SERVICES = ["databrew"]

_CSV = "station,depth\nalpha,14\nbeta,22\ngamma,9\n"
_DONE = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT")
_INLINE = "busy-check-bucket-access"
_BUSY = ("ConflictException", "Job is already running.")


def _assert_run_id(run_id):
    """StartJobRun returns a RunId string of 1 to 255 characters (JobRunId)."""
    assert isinstance(run_id, str) and 1 <= len(run_id) <= 255, (
        f"StartJobRun returned a RunId of type {type(run_id).__name__}, length "
        f"{len(run_id) if isinstance(run_id, str) else 'n/a'}, not a 1-255 character string"
    )


def _rejection(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "dp:api", "plane:data",
      "plane:control")
def run(ctx) -> None:
    """StartJobRun on a profile job whose run is still active is refused with ConflictException
    and starts nothing; once that run has ended, the same call starts a second, listed run.

    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_StartJobRun.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    brew = ctx.client("databrew")

    bucket = ctx.unique_name("sim2real-brew-busy-")
    spec = {"Bucket": bucket}
    # S3 rejects a LocationConstraint naming us-east-1, the default bucket Region.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key="data/depths.csv", Body=_CSV.encode())

    role_arn = _service_role(ctx, iam, bucket)

    dataset = ctx.unique_name("sim2real-brew-busy-ds-")
    brew.create_dataset(
        Name=dataset,
        Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "data/depths.csv"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_missing_is_fine(lambda: brew.delete_dataset(Name=dataset)))

    job = ctx.unique_name("sim2real-brew-busy-job-")
    _after_trust_settles(
        lambda: brew.create_profile_job(
            Name=job,
            DatasetName=dataset,
            RoleArn=role_arn,
            OutputLocation={"Bucket": bucket, "Key": "result/"},
            LogSubscription="DISABLE",
            MaxRetries=0,
            Timeout=20,
            Tags={"sim2real": CHECK},
        )
    )
    ctx.on_cleanup(lambda: _end_runs_and_delete(brew, job))

    first = brew.start_job_run(Name=job)["RunId"]
    _assert_run_id(first)
    got = _rejection(lambda: brew.start_job_run(Name=job))
    assert got == _BUSY, f"a start while a run was active drew {got!r}, expected {_BUSY!r}"

    ended = _run_end(brew, job, first, ctx)
    assert ended["State"] == "SUCCEEDED", (
        f"the first run ended {ended['State']!r}: {ended.get('ErrorMessage')!r}"
    )
    only = _until_listed(brew, job, {first})
    assert first in only, "the started run never appeared in ListJobRuns"
    extra = only - {first}
    assert not extra, f"after the refused start the job lists {len(extra)} run(s) besides the first"

    second = _start_past_busy(brew, job)
    _assert_run_id(second)
    assert second != first, "the start after the first run ended reused its RunId"
    done = _run_end(brew, job, second, ctx)
    assert done["State"] == "SUCCEEDED", (
        f"the second run ended {done['State']!r}: {done.get('ErrorMessage')!r}"
    )
    both = _until_listed(brew, job, {first, second})
    assert both == {first, second}, f"the job lists {len(both)} run(s), not the two started"


def _missing_is_fine(undo):
    """Teardown in which only ResourceNotFoundException counts as already removed."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _clear_bucket(s3, bucket):
    """Empties and deletes the bucket; NoSuchBucket counts as removed."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _service_role(ctx, iam, bucket):
    """A DataBrew-assumable role granted S3 access to this check's bucket alone."""
    name = ctx.unique_name("sim2real-brew-busy-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "databrew.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_no_entity_is_fine(lambda: iam.delete_role(RoleName=name)))
    allow = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:PutObject", "s3:GetObject"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName=_INLINE, PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_no_entity_is_fine(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_INLINE)))
    return arn


def _no_entity_is_fine(undo):
    """Teardown in which only NoSuchEntity counts as already removed."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return call


def _after_trust_settles(create, attempts=10):
    """Retries only the not-yet-assumable-role refusal of a just-created role, with backoff."""
    wait = 2.0
    for attempt in range(attempts):
        try:
            return create()
        except ClientError as exc:
            said = exc.response["Error"].get("Message", "")
            if attempt == attempts - 1 or (
                "trusted entity" not in said and "assume" not in said.lower()
            ):
                raise
            time.sleep(wait)
            wait = min(wait * 2, 20.0)
    raise AssertionError("unreachable")


def _start_past_busy(brew, job, attempts=10):
    """StartJobRun, riding out the brief spell after a run ends while the job still reads busy."""
    wait = 2.0
    for attempt in range(attempts):
        try:
            return brew.start_job_run(Name=job)["RunId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == attempts - 1 or (err["Code"], err.get("Message")) != _BUSY:
                raise
            time.sleep(wait)
            wait = min(wait * 2, 30.0)
    raise AssertionError("unreachable")


def _run_end(brew, job, run_id, ctx):
    """Polls DescribeJobRun until the run ends, within the check's remaining time."""
    span = max(30.0, min(600.0, (ctx.time_left() or 600.0) - 90.0))
    cutoff = time.monotonic() + span
    while True:
        seen = brew.describe_job_run(Name=job, RunId=run_id)
        if seen["State"] in _DONE:
            return seen
        if time.monotonic() > cutoff:
            raise AssertionError(f"run still {seen['State']!r} after {span:.0f}s")
        time.sleep(2)


def _until_listed(brew, job, wanted, budget_s=60.0):
    """Polls ListJobRuns until every wanted run is listed; returns the listed run ids."""
    cutoff = time.monotonic() + budget_s
    while True:
        ids = {r["RunId"] for page in brew.get_paginator("list_job_runs").paginate(Name=job)
               for r in page["JobRuns"]}
        if wanted <= ids or time.monotonic() > cutoff:
            return ids
        time.sleep(2)


def _end_runs_and_delete(brew, job):
    """Stops any run still active, waits until it has ended, then deletes the job."""
    try:
        runs = [r for page in brew.get_paginator("list_job_runs").paginate(Name=job)
                for r in page["JobRuns"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for entry in runs:
        if entry["State"] in _DONE:
            continue
        brew.stop_job_run(Name=job, RunId=entry["RunId"])
        cutoff = time.monotonic() + 300
        while brew.describe_job_run(Name=job, RunId=entry["RunId"])["State"] not in _DONE:
            if time.monotonic() > cutoff:
                raise AssertionError(f"a run of {job} had not ended 300s after StopJobRun")
            time.sleep(2)
    _missing_is_fine(lambda: brew.delete_job(Name=job))()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
