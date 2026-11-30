"""profile-job-run-past-its-timeout-ends-timeout."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-job-run-past-its-timeout-ends-timeout"
GROUP = "profile-jobs"
SERVICES = ["databrew"]

SAMPLE = "sku,qty,price\nA-1,3,9.50\nB-7,1,120.00\nC-2,12,0.75\n"
TERMINAL = ("SUCCEEDED", "FAILED", "TIMEOUT", "STOPPED")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A profile job created with a one-minute Timeout ends its run in TIMEOUT, after at least that
    minute, and ListJobRuns reports that run with State TIMEOUT; once the job is deleted its run
    history is refused as not found.

    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_CreateProfileJob.html
    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_ListJobRuns.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    brew = ctx.client("databrew")
    label = {"sim2real": CHECK}

    bucket = ctx.unique_name("sim2real-behav-brewto-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="source/stock.csv", Body=SAMPLE.encode())

    role_arn = _profile_role(ctx, iam, bucket)

    dataset = ctx.unique_name("sim2real-behav-brewto-ds-")
    brew.create_dataset(
        Name=dataset,
        Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "source/stock.csv"}},
        Tags=label,
    )
    ctx.on_cleanup(
        _teardown(lambda: brew.delete_dataset(Name=dataset), "ResourceNotFoundException")
    )

    job = ctx.unique_name("sim2real-behav-brewto-job-")
    _first_use_of_role(
        lambda: brew.create_profile_job(
            Name=job,
            DatasetName=dataset,
            RoleArn=role_arn,
            OutputLocation={"Bucket": bucket, "Key": "profile/"},
            LogSubscription="DISABLE",
            MaxRetries=0,
            Timeout=1,
            Tags=label,
        )
    )
    ctx.on_cleanup(_teardown(lambda: _retire_job(brew, job), "ResourceNotFoundException"))

    listed = _poll(
        lambda: [j for j in _jobs_of_dataset(brew, dataset) if j["Name"] == job],
        "the new profile job in ListJobs for its dataset",
    )
    assert listed[0]["Type"] == "PROFILE", f"listed job type {listed[0].get('Type')!r}"
    assert listed[0]["Timeout"] == 1, f"listed job Timeout {listed[0].get('Timeout')!r}, want 1"

    run_id = brew.start_job_run(Name=job)["RunId"]
    assert isinstance(run_id, str) and 1 <= len(run_id) <= 255 and run_id.strip() == run_id, (
        f"StartJobRun RunId is not a 1-255 character id: length {len(run_id or '')}"
    )
    finished = _poll(
        lambda: _terminal(brew.describe_job_run(Name=job, RunId=run_id)),
        "the profile job run to reach a terminal state",
        budget_s=_budget_s(ctx, 900.0, 120.0),
        cap_s=900.0,
    )
    assert finished["State"] == "TIMEOUT", (
        f"run with a 1-minute Timeout ended {finished['State']!r}, want 'TIMEOUT'; "
        f"ErrorMessage={finished.get('ErrorMessage')!r}"
    )
    # elapsed-bound: Timeout is a documented time semantic; the run may not end before it.
    ran_for = (finished["CompletedOn"] - finished["StartedOn"]).total_seconds()
    assert ran_for >= 60, f"run ended TIMEOUT after {ran_for:.1f}s, before its 60 s Timeout"

    runs = _poll(
        lambda: [r for r in _runs_of(brew, job) if r.get("RunId") == run_id and
                 r.get("State") in TERMINAL],
        "the finished run in ListJobRuns",
    )
    assert len(runs) == 1, f"ListJobRuns held {len(runs)} entries for one run id"
    assert runs[0]["State"] == "TIMEOUT", f"ListJobRuns State {runs[0]['State']!r}, want TIMEOUT"
    assert runs[0]["JobName"] == job, f"ListJobRuns JobName {runs[0].get('JobName')!r}"
    assert runs[0]["DatasetName"] == dataset, f"ListJobRuns DatasetName {runs[0].get('DatasetName')!r}"

    brew.delete_job(Name=job)
    got = _refusal(lambda: brew.list_job_runs(Name=job))
    code, message = got
    assert code == "ResourceNotFoundException", f"ListJobRuns on the deleted job: {code!r}"
    message = message or ""
    assert (
        message.startswith("The job ") and message.endswith(" wasn't found.") and job in message
    ), f"ListJobRuns on the deleted job: {message!r}, want the name between 'The job ' and '.'"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded where AWS refuses it")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _poll(read, what, budget_s=120.0, cap_s=None):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"waited {budget_s:.0f}s for {what}; never observed")
        time.sleep(2)


def _terminal(run):
    return run if run.get("State") in TERMINAL else None


def _jobs_of_dataset(brew, dataset):
    return [j for page in brew.get_paginator("list_jobs").paginate(DatasetName=dataset)
            for j in page.get("Jobs", [])]


def _runs_of(brew, job):
    return [r for page in brew.get_paginator("list_job_runs").paginate(Name=job)
            for r in page.get("JobRuns", [])]


def _retire_job(brew, job):
    """Stop any run still going and wait for it to end before the job is deleted."""
    for r in _runs_of(brew, job):
        if r.get("State") not in TERMINAL:
            brew.stop_job_run(Name=job, RunId=r["RunId"])
    _poll(lambda: all(r.get("State") in TERMINAL for r in _runs_of(brew, job)),
          "every run of the job to end", budget_s=300.0)
    brew.delete_job(Name=job)


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _profile_role(ctx, iam, bucket):
    """A role the profile job assumes, limited to this check's bucket."""
    name = ctx.unique_name("sim2real-behav-brewto-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "databrew.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
                   "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"),
        "NoSuchEntity"))
    return arn


def _first_use_of_role(call):
    """A new role becomes assumable by the service with no readable signal; retry its first use."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "")
            if ("trusted entity" not in text and "Access denied to s3:" not in text) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
