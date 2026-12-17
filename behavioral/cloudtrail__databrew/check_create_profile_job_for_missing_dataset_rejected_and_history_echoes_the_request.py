"""create-profile-job-for-missing-dataset-rejected-and-history-echoes-the-request."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-profile-job-for-missing-dataset-rejected-and-history-echoes-the-request"
GROUP = "cross-service"
SERVICES = ["cloudtrail", "databrew"]

# Event history typically surfaces a management event within 5-15 minutes.
_HISTORY_BUDGET_S = 1200
# LookupEvents is rate limited to two requests per second per account and Region.
_HISTORY_PAUSE_CAP_S = 30
_ROWS_KEY = "input/rows.csv"
_REPORT_KEY = "profiles/"


def _teardown(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def _undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an acceptance raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _remove_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _brew_role(ctx, iam, name, bucket):
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "databrew.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    rights = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                       "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="profile-io", PolicyDocument=json.dumps(rights))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="profile-io"), "NoSuchEntity"))
    return arn


def _create_job(brew, **request):
    """CreateProfileJob, retried while the new role is not yet trusted by the service."""
    pause = 2
    for attempt in range(10):
        try:
            return brew.create_profile_job(**request)
        except ClientError as exc:
            untrusted = "is not a trusted entity" in exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or not untrusted:
                raise
            if attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16)
    raise AssertionError("unreachable")


def _profile_records(ct, since, wanted):
    """CreateProfileJob records in event history whose request names one of ``wanted``."""
    found, shapes = {}, set()
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateProfileJob"}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            asked = record.get("requestParameters") or {}
            shapes.add(tuple(sorted(asked)))
            if asked.get("Name") in wanted:
                found.setdefault(asked["Name"], []).append(record)
    return found, shapes


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateProfileJob on a dataset that does not exist is refused and makes no job; a valid one
    is created, and event history records the refusal and echoes the valid request's parameters.
    """
    brew = ctx.client("databrew")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-brew-")
    bucket = base.lower()
    since = datetime.now(timezone.utc) - timedelta(minutes=2)

    args = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_ROWS_KEY, Body=b"city,count\nlisbon,3\nporto,5\n")
    role_arn = _brew_role(ctx, iam, base, bucket)

    dataset = f"{base}-rows"
    brew.create_dataset(
        Name=dataset, Format="CSV",
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": _ROWS_KEY}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: brew.delete_dataset(Name=dataset), "ResourceNotFoundException"))

    output = {"Bucket": bucket, "Key": _REPORT_KEY}
    job = f"{base}-profile"
    created = _create_job(brew, Name=job, DatasetName=dataset, RoleArn=role_arn,
                          OutputLocation=output, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: brew.delete_job(Name=job), "ResourceNotFoundException"))
    assert created["Name"] == job, f"CreateProfileJob answered name {created['Name']!r}"
    read = brew.describe_job(Name=job)
    assert (read["Type"], read["DatasetName"], read["RoleArn"]) == ("PROFILE", dataset, role_arn), (
        f"DescribeJob reads type {read['Type']!r}, dataset {read['DatasetName'] == dataset!r}, "
        f"role {read['RoleArn'] == role_arn!r}"
    )

    refused_job = f"{base}-orphan"
    missing = f"{base}-never-made"
    got = _refusal(lambda: brew.create_profile_job(
        Name=refused_job, DatasetName=missing, RoleArn=role_arn, OutputLocation=output,
        Tags={"sim2real": CHECK}))
    code, message = got
    named = message.startswith("Dataset ") and message.endswith(" wasn't found")
    assert (code, named, missing in message) == ("ResourceNotFoundException", True, True), (
        f"a profile job on a dataset that does not exist answered {got!r}"
    )
    code, message = _refusal(lambda: brew.describe_job(Name=refused_job))
    named = message.startswith("Job ") and message.endswith(" wasn't found.")
    assert (code, named, refused_job in message) == ("ResourceNotFoundException", True, True), (
        f"reading the refused job answered {(code, message)!r}"
    )

    wanted = {refused_job, job}
    deadline = time.monotonic() + min(_HISTORY_BUDGET_S, (ctx.time_left() or 900.0) - 90)
    wait = 2
    while True:
        records, shapes = _profile_records(ct, since, wanted)
        settled = [r for r in records.get(job, []) if not r.get("errorCode")]
        if refused_job in records and settled:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history held CreateProfileJob records for {len(records)} of the 2 job "
                f"names before the wait ran out; request member sets seen: {sorted(shapes)!r}"
            )
        time.sleep(wait)
        wait = min(wait * 2, _HISTORY_PAUSE_CAP_S)

    bad, good = records[refused_job], settled
    assert len(bad) == 1 and len(good) == 1, (
        f"expected one refused and one accepted record, got {len(bad)} and {len(good)}"
    )
    assert (bad[0]["eventSource"], bad[0].get("errorCode"), bad[0]["requestParameters"].get(
        "DatasetName") == missing) == ("databrew.amazonaws.com", "ResourceNotFoundException", True), (
        f"the refused record reads {bad[0]['eventSource']!r}, code {bad[0].get('errorCode')!r}"
    )
    asked = good[0]["requestParameters"]
    echoed = (asked.get("OutputLocation"), asked.get("DatasetName") == dataset,
              asked.get("RoleArn") == role_arn)
    assert echoed == (output, True, True), (
        f"the accepted record echoes output {echoed[0]!r}, dataset match {echoed[1]!r}, "
        f"role match {echoed[2]!r}"
    )
    answered = (good[0].get("responseElements") or {}).get("Name")
    assert (good[0].get("errorCode"), answered == job) == (None, True), (
        f"the accepted record carries code {good[0].get('errorCode')!r}, response name match "
        f"{answered == job!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
