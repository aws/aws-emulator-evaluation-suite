"""list-job-runs-pages-two-profile-runs-one-per-page."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-job-runs-pages-two-profile-runs-one-per-page"
GROUP = "job-runs"
SERVICES = ["databrew"]

_SAMPLE = "city,visits\nlisbon,12\nporto,7\nfaro,3\nbraga,9\n"
_FINISHED = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT")
_ACCESS_POLICY = "profile-data-access"


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """Each run of a profile job is listed by ListJobRuns once started, and MaxResults=1 pages
    hand out the two runs one per page, chained by NextToken, in the order of the unpaged list.

    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_ListJobRuns.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    brew = ctx.client("databrew")

    bucket = ctx.unique_name("sim2real-brew-pg-")
    create = {"Bucket": bucket}
    # S3 rejects a LocationConstraint naming us-east-1, the default bucket Region.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key="src/visits.csv", Body=_SAMPLE.encode())

    role_arn = _profile_role(ctx, iam, bucket)

    dataset = ctx.unique_name("sim2real-brew-pg-ds-")
    brew.create_dataset(
        Name=dataset,
        Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "src/visits.csv"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone_ok(lambda: brew.delete_dataset(Name=dataset)))

    job = ctx.unique_name("sim2real-brew-pg-job-")
    _until_role_usable(
        lambda: brew.create_profile_job(
            Name=job,
            DatasetName=dataset,
            RoleArn=role_arn,
            OutputLocation={"Bucket": bucket, "Key": "profiles/"},
            LogSubscription="DISABLE",
            MaxRetries=0,
            Timeout=20,
            Tags={"sim2real": CHECK},
        )
    )
    ctx.on_cleanup(lambda: _settle_and_delete_job(brew, job))

    run_ids = []
    for _ in range(2):
        run_id = _start_when_idle(brew, job)
        size = len(run_id) if isinstance(run_id, str) else None
        assert size is not None and 1 <= size <= 255, (
            f"StartJobRun returned a RunId of length {size}, not a 1-255 character string"
        )
        run_ids.append(run_id)
        listed = _until_listed(brew, job, run_id)
        assert listed["JobName"] == job, f"listed run names job {listed.get('JobName')!r}"
        assert listed["DatasetName"] == dataset, (
            f"listed run names dataset {listed.get('DatasetName')!r}, expected {dataset!r}"
        )
        final = _until_finished(brew, job, run_id, ctx)
        assert final["State"] == "SUCCEEDED", (
            f"profile run ended {final['State']!r}: {final.get('ErrorMessage')!r}"
        )
    assert run_ids[0] != run_ids[1], "two StartJobRun calls returned the same RunId"

    profiles = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix="profiles/")
                .get("Contents", [])]
    assert len(profiles) >= 2, f"two successful profile runs left only {profiles!r} in S3"

    whole = [r["RunId"] for r in brew.list_job_runs(Name=job)["JobRuns"]]
    assert sorted(whole) == sorted(run_ids), (
        f"the unpaged list holds {len(whole)} run(s), not exactly the two started"
    )

    pages = []
    token = None
    for _ in range(5):
        kwargs = {"Name": job, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = brew.list_job_runs(**kwargs)
        pages.append([r["RunId"] for r in page["JobRuns"]])
        token = page.get("NextToken")
        if not token:
            break
    assert token is None, f"NextToken still chained after {len(pages)} pages of one run"
    assert all(len(p) <= 1 for p in pages), f"a MaxResults=1 page held more: {pages!r}"
    assert len(pages[0]) == 1 and pages[0][0] in run_ids, (
        f"the first page did not hold one of the two runs: {len(pages[0])} item(s)"
    )
    assert len(pages) >= 2, "the first of two runs came back with no NextToken"
    paged = [rid for p in pages for rid in p]
    assert paged == whole, (
        f"paging returned the runs as {paged!r}, the unpaged list as {whole!r}"
    )


def _gone_ok(undo):
    """A teardown that treats only ResourceNotFoundException as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _drop_bucket(s3, bucket):
    """Removes every object, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _profile_role(ctx, iam, bucket):
    """A role databrew.amazonaws.com may assume, scoped to this check's bucket."""
    name = ctx.unique_name("sim2real-brew-pg-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "databrew.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_role_gone_ok(lambda: iam.delete_role(RoleName=name)))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName=_ACCESS_POLICY,
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_role_gone_ok(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_ACCESS_POLICY)))
    return arn


def _role_gone_ok(undo):
    """A teardown that treats only IAM's NoSuchEntity as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return call


def _until_role_usable(create, attempts=10):
    """A fresh role is not assumable by DataBrew at once; retry only that refusal, with backoff."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return create()
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if attempt == attempts - 1 or (
                "trusted entity" not in msg and "assume" not in msg.lower()
            ):
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _start_when_idle(brew, job, attempts=10):
    """Starts a run; a job whose last run just ended can still answer that it is running."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return brew.start_job_run(Name=job)["RunId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == attempts - 1 or (err["Code"], err.get("Message")) != (
                "ConflictException", "Job is already running."
            ):
                raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


def _until_listed(brew, job, run_id, budget_s=60.0):
    """Polls ListJobRuns until the started run is in it, and returns its entry."""
    deadline = time.monotonic() + budget_s
    while True:
        for page in brew.get_paginator("list_job_runs").paginate(Name=job):
            for entry in page["JobRuns"]:
                if entry.get("RunId") == run_id:
                    return entry
        if time.monotonic() > deadline:
            raise AssertionError(f"a started run was not listed by ListJobRuns in {budget_s}s")
        time.sleep(2)


def _until_finished(brew, job, run_id, ctx):
    """Polls DescribeJobRun to a terminal state inside the check's remaining time."""
    budget_s = max(30.0, min(600.0, (ctx.time_left() or 600.0) - 90.0))
    deadline = time.monotonic() + budget_s
    while True:
        got = brew.describe_job_run(Name=job, RunId=run_id)
        if got["State"] in _FINISHED:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {got['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _settle_and_delete_job(brew, job):
    """Stops any unfinished run and waits for it to end before deleting the job."""
    try:
        runs = [r for page in brew.get_paginator("list_job_runs").paginate(Name=job)
                for r in page["JobRuns"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for entry in runs:
        if entry["State"] in _FINISHED:
            continue
        brew.stop_job_run(Name=job, RunId=entry["RunId"])
        deadline = time.monotonic() + 300
        while brew.describe_job_run(Name=job, RunId=entry["RunId"])["State"] not in _FINISHED:
            if time.monotonic() > deadline:
                raise AssertionError(f"run of {job} did not stop within 300s")
            time.sleep(2)
    _gone_ok(lambda: brew.delete_job(Name=job))()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
