"""profile-job-run-statistics-land-in-s3-and-stop-after-finish-is-a-no-op."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-job-run-statistics-land-in-s3-and-stop-after-finish-is-a-no-op"
GROUP = "profile-jobs"
SERVICES = ["databrew"]

_RUN_BUDGET_S = 600
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMEOUT", "STOPPED")
# Four rows: one qty cell and one colour cell are empty, "red" occurs twice and "blue" once.
_INVENTORY = "sku,qty,colour\nk1,3,red\nk2,,blue\nk3,7,red\nk4,10,\n"
_SOURCE_KEY = "incoming/inventory.csv"
_PROFILE_PREFIX = "profiles/"
_RUN_ID = re.compile(r"db_[0-9a-f]{64}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _until_terminal(ctx, db, job, run_id, budget_s):
    """The run's description once its State is terminal, polled within the check's time left."""
    left = ctx.time_left()
    limit = budget_s if left is None else min(budget_s, max(left - 60, 0))
    deadline = time.monotonic() + limit
    while True:
        described = db.describe_job_run(Name=job, RunId=run_id)
        if described["State"] in _TERMINAL:
            return described
        if time.monotonic() > deadline:
            raise AssertionError(
                f"run of {job} still {described['State']!r} after {limit:.0f}s"
            )
        time.sleep(2)


def _retire_job(ctx, db, job):
    """Stop any unfinished run, wait for it to end, then delete the job."""
    runs = db.list_job_runs(Name=job)["JobRuns"]
    for item in runs:
        if item.get("State") not in _TERMINAL:
            db.stop_job_run(Name=job, RunId=item["RunId"])
            _until_terminal(ctx, db, job, item["RunId"], 300)
    db.delete_job(Name=job)


def _empty_and_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _once_role_is_usable(fn):
    """Call ``fn`` until DataBrew sees the new role's trust and access; IAM accepts both before
    they propagate, so only those two refusals are retried, a bounded number of times."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            unpropagated = (
                "is not a trusted entity" in err.get("Message", "")
                or err.get("Code") == "AccessDeniedException"
            )
            if not unpropagated or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A profile job run writes JSON statistics derived from the CSV to S3; DescribeJobRun of a
    never-started run id is not found, while StopJobRun on the finished run, or on that unknown
    id, is accepted, echoes the id and changes no run.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    db = ctx.client("databrew")

    bucket = ctx.unique_name("sim2real-behav-dbprofile-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=_INVENTORY.encode())

    role = ctx.unique_name("sim2real-behav-dbprofile-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "databrew.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    io_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
                       "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="profile-bucket-io",
                        PolicyDocument=json.dumps(io_policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="profile-bucket-io"),
        "NoSuchEntity"))

    dataset = ctx.unique_name("sim2real-behav-dbprofile-ds-")
    db.create_dataset(
        Name=dataset,
        Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": _SOURCE_KEY}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: db.delete_dataset(Name=dataset), "ResourceNotFoundException"))

    job = ctx.unique_name("sim2real-behav-dbprofile-job-")
    _once_role_is_usable(lambda: db.create_profile_job(
        Name=job,
        DatasetName=dataset,
        RoleArn=role_arn,
        LogSubscription="DISABLE",
        OutputLocation={"Bucket": bucket, "Key": _PROFILE_PREFIX},
        Tags={"sim2real": CHECK},
    ))
    ctx.on_cleanup(_teardown(lambda: _retire_job(ctx, db, job), "ResourceNotFoundException"))

    never_started = "db_" + "5" * 64
    code, message = _refusal(lambda: db.describe_job_run(Name=job, RunId=never_started))
    assert code == "ResourceNotFoundException", f"describing a never-started run gave {code!r}"
    assert message.startswith("Job Run with job name: ") and message.endswith(" was not found."), (
        f"unexpected not-found message: {message!r}"
    )
    assert f"{job} and runId: {never_started}" in message, (
        f"the not-found message does not name the job and the run id: {message!r}"
    )

    run_id = db.start_job_run(Name=job)["RunId"]
    assert _RUN_ID.fullmatch(run_id), f"StartJobRun returned a run id of length {len(run_id)}"
    finished = _until_terminal(ctx, db, job, run_id, _RUN_BUDGET_S)
    assert finished.get("RunId") == run_id, "the described run reports a different run id"
    assert finished["State"] == "SUCCEEDED", (
        f"the profile run ended {finished['State']!r}: {finished.get('ErrorMessage')!r}"
    )
    assert finished["JobName"] == job and finished["DatasetName"] == dataset, (
        f"the run names job {finished.get('JobName')!r} and dataset {finished.get('DatasetName')!r}"
    )
    outputs = finished.get("Outputs") or []
    assert len(outputs) == 1 and outputs[0]["Location"]["Bucket"] == bucket, (
        f"expected one output in the job's bucket, got {outputs!r}"
    )
    out_key = outputs[0]["Location"]["Key"]
    assert out_key.startswith(_PROFILE_PREFIX) and out_key.endswith(".json"), (
        f"the reported profile key {out_key!r} is not a JSON object under {_PROFILE_PREFIX!r}"
    )

    # Independent read: the object the run reported exists, and its statistics match the input.
    listed = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix=_PROFILE_PREFIX)
              .get("Contents", [])]
    assert listed == [out_key], f"objects under the profile prefix were {listed!r}"
    profile = json.loads(s3.get_object(Bucket=bucket, Key=out_key)["Body"].read())
    assert profile.get("jobName") == job and profile.get("jobRunId") == run_id, (
        f"the profile names job {profile.get('jobName')!r} run {profile.get('jobRunId')!r}"
    )
    assert profile.get("sampleSize") == 4 and profile.get("duplicateRowsCount") == 0, (
        f"sampleSize {profile.get('sampleSize')!r}, duplicateRowsCount "
        f"{profile.get('duplicateRowsCount')!r}; the CSV has 4 distinct rows"
    )
    columns = {c["name"]: c for c in profile.get("columns", [])}
    assert sorted(columns) == ["colour", "qty", "sku"], f"profiled columns {sorted(columns)!r}"
    qty = columns["qty"]
    got = {k: qty.get(k) for k in ("type", "missingValuesCount", "min", "max", "sum",
                                   "distinctValuesCount")}
    want = {"type": "int", "missingValuesCount": 1, "min": 3, "max": 10, "sum": 20,
            "distinctValuesCount": 3}
    assert got == want, f"qty statistics {got!r}, expected {want!r}"
    colour = columns["colour"]
    got = {k: colour.get(k) for k in ("type", "missingValuesCount", "distinctValuesCount",
                                      "uniqueValuesCount")}
    want = {"type": "string", "missingValuesCount": 1, "distinctValuesCount": 2,
            "uniqueValuesCount": 1}
    assert got == want, f"colour statistics {got!r}, expected {want!r}"
    sku = columns["sku"]
    assert (sku.get("distinctValuesCount"), sku.get("missingValuesCount")) == (4, 0), (
        f"sku distinct/missing were {sku.get('distinctValuesCount')!r}/"
        f"{sku.get('missingValuesCount')!r}"
    )

    # Stopping a run that already finished is accepted and leaves the run as it was.
    stopped = db.stop_job_run(Name=job, RunId=run_id)
    assert stopped["RunId"] == run_id, f"StopJobRun echoed {stopped.get('RunId')!r}"
    after = db.describe_job_run(Name=job, RunId=run_id)
    assert after["State"] == "SUCCEEDED", f"the finished run became {after['State']!r}"
    assert after.get("CompletedOn") == finished.get("CompletedOn"), (
        f"CompletedOn moved from {finished.get('CompletedOn')!r} to {after.get('CompletedOn')!r}"
    )

    # StopJobRun does not validate the run id against the job's runs: it echoes it, adding none.
    echoed = db.stop_job_run(Name=job, RunId=never_started)
    assert echoed["RunId"] == never_started, f"StopJobRun echoed {echoed.get('RunId')!r}"
    runs = [(r.get("RunId"), r.get("State")) for r in db.list_job_runs(Name=job)["JobRuns"]]
    assert runs == [(run_id, "SUCCEEDED")], f"the job's runs were {runs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
