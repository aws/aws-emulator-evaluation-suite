"""profile-job-writes-profile-under-updated-output-location."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-job-writes-profile-under-updated-output-location"
GROUP = "profile-jobs"
SERVICES = ["databrew"]

# Five data rows, three columns; `region` holds one blank cell.
TABLE = "city,region,visits\nOslo,north,12\nLima,,7\nPune,west,30\nKobe,south,5\nNice,south,19\n"
ENDED = ("SUCCEEDED", "FAILED", "TIMEOUT", "STOPPED")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """After UpdateProfileJob moves a profile job's OutputLocation, its run writes the profile only
    under the new prefix, and the profile counts the dataset's five rows and three columns.

    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_UpdateProfileJob.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    brew = ctx.client("databrew")
    label = {"sim2real": CHECK}

    bucket = ctx.unique_name("sim2real-behav-brewpf-")
    spec = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="raw/visits.csv", Body=TABLE.encode())

    role_arn = _job_role(ctx, iam, bucket)

    dataset = ctx.unique_name("sim2real-behav-brewpf-ds-")
    brew.create_dataset(
        Name=dataset,
        Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "raw/visits.csv"}},
        Tags=label,
    )
    ctx.on_cleanup(
        _teardown(lambda: brew.delete_dataset(Name=dataset), "ResourceNotFoundException")
    )

    job = ctx.unique_name("sim2real-behav-brewpf-job-")
    _retry_role_trust(
        lambda: brew.create_profile_job(
            Name=job,
            DatasetName=dataset,
            RoleArn=role_arn,
            OutputLocation={"Bucket": bucket, "Key": "first/"},
            LogSubscription="DISABLE",
            MaxRetries=0,
            Timeout=20,
            Tags=label,
        )
    )
    ctx.on_cleanup(_teardown(lambda: _remove_job(brew, job), "ResourceNotFoundException"))

    brew.update_profile_job(
        Name=job,
        RoleArn=role_arn,
        OutputLocation={"Bucket": bucket, "Key": "moved/"},
        LogSubscription="DISABLE",
        MaxRetries=0,
        Timeout=20,
    )
    described = brew.describe_job(Name=job)
    assert [o["Location"]["Key"] for o in described["Outputs"]] == ["moved/"], (
        f"DescribeJob Outputs after update {described['Outputs']!r}"
    )

    run_id = brew.start_job_run(Name=job)["RunId"]
    assert isinstance(run_id, str) and 1 <= len(run_id) <= 255 and run_id.strip() == run_id, (
        f"StartJobRun RunId is not a 1-255 character id: length {len(run_id or '')}"
    )
    done = _wait_for(
        lambda: _ended(brew.describe_job_run(Name=job, RunId=run_id)),
        "the profile run to end",
        budget_s=_budget_s(ctx, 1200.0, 120.0),
        cap_s=1200.0,
    )
    assert done["State"] == "SUCCEEDED", (
        f"profile run ended {done['State']!r}: {done.get('ErrorMessage')!r}"
    )

    # Job creation may leave a write-access probe object under the first prefix; no profile.
    first = [k for k in _keys(s3, bucket, "first/") if k.endswith(".json")]
    assert first == [], f"the run wrote a profile under the replaced prefix: {first!r}"
    moved = [k for k in _keys(s3, bucket, "moved/") if k.endswith(".json")]
    assert len(moved) == 1, f"profile objects under the new prefix: {moved!r}"
    profile = json.loads(s3.get_object(Bucket=bucket, Key=moved[0])["Body"].read())
    assert profile["jobName"] == job, f"profile names job {profile.get('jobName')!r}"
    assert profile["jobRunId"] == run_id, "profile names a different run id than StartJobRun"
    assert profile["sampleSize"] == 5, f"profile sampleSize {profile.get('sampleSize')!r}, want 5"
    assert profile["duplicateRowsCount"] == 0, (
        f"profile duplicateRowsCount {profile.get('duplicateRowsCount')!r}, want 0"
    )
    columns = {c["name"]: c for c in profile["columns"]}
    assert sorted(columns) == ["city", "region", "visits"], (
        f"profiled columns {sorted(columns)!r}; first entry keys {sorted(profile['columns'][0])!r}"
    )
    blanks = {name: col.get("missingValuesCount") for name, col in columns.items()}
    assert blanks == {"city": 0, "region": 1, "visits": 0}, (
        f"missing values per column {blanks!r}; region keys {sorted(columns['region'])!r}"
    )


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _wait_for(read, what, budget_s=120.0, cap_s=None):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if seen:
            return seen
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what}: not observed within {budget_s:.0f}s")
        time.sleep(2)


def _ended(job_run):
    return job_run if job_run.get("State") in ENDED else None


def _keys(s3, bucket, prefix):
    return sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for o in page.get("Contents", []))


def _remove_job(brew, job):
    """Stop a run still in progress and let it end, then delete the job."""
    runs = [r for page in brew.get_paginator("list_job_runs").paginate(Name=job)
            for r in page.get("JobRuns", [])]
    live = [r["RunId"] for r in runs if r.get("State") not in ENDED]
    for run_id in live:
        brew.stop_job_run(Name=job, RunId=run_id)
    for run_id in live:
        _wait_for(lambda rid=run_id: _ended(brew.describe_job_run(Name=job, RunId=rid)),
                  "a stopped run to end", budget_s=300.0)
    brew.delete_job(Name=job)


def _clear_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _job_role(ctx, iam, bucket):
    """A databrew-assumable role scoped to this check's bucket."""
    role = ctx.unique_name("sim2real-behav-brewpf-role-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "databrew.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="profile-io", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="profile-io"), "NoSuchEntity"))
    return arn


def _retry_role_trust(create):
    """Retry the role's first use while the service cannot yet assume it."""
    for attempt in range(10):
        try:
            return create()
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            settling = "trusted entity" in message or "Access denied to s3:" in message
            if not settling or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
