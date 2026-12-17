"""create-task-with-missing-location-rejected-and-history-carries-the-task-arn."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-task-with-missing-location-rejected-and-history-carries-the-task-arn"
GROUP = "cross-service"
SERVICES = ["cloudtrail", "datasync"]

# Event history typically surfaces a management event within 5-15 minutes.
_HISTORY_BUDGET_S = 1200
# LookupEvents is rate limited to two requests per second per account and Region.
_HISTORY_PAUSE_CAP_S = 30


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


def _drop_bucket(s3, bucket):
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _access_role(ctx, iam, name, bucket):
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow",
             "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:GetObjectTagging",
                        "s3:PutObjectTagging", "s3:AbortMultipartUpload",
                        "s3:ListMultipartUploadParts"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"), "NoSuchEntity"))
    return arn


def _location(ctx, ds, bucket, role_arn, folder):
    """An S3 location on ``folder``, retried while the new role is not yet assumable."""
    pause = 2
    for attempt in range(10):
        try:
            arn = ds.create_location_s3(
                S3BucketArn=f"arn:aws:s3:::{bucket}", Subdirectory=folder,
                S3Config={"BucketAccessRoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["LocationArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16)
    ctx.on_cleanup(_teardown(lambda: ds.delete_location(LocationArn=arn),
                             "InvalidRequestException"))
    return arn


def _task_names(ds):
    names = {}
    for page in ds.get_paginator("list_tasks").paginate():
        for task in page["Tasks"]:
            names[task.get("Name")] = task["TaskArn"]
    return names


def _create_task_records(ct, since, wanted):
    """CreateTask records in event history whose request carries one of ``wanted`` names."""
    found, shapes = {}, set()
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateTask"}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            asked = record.get("requestParameters") or {}
            shapes.add(tuple(sorted(asked)))
            if asked.get("name") in wanted:
                found.setdefault(asked["name"], []).append(record)
    return found, shapes


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateTask naming a location that does not exist is refused and makes no task; a valid
    CreateTask returns a TaskArn, and event history records the refusal and that same TaskArn.
    """
    ds = ctx.client("datasync")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-ds-")
    bucket = base.lower()
    since = datetime.now(timezone.utc) - timedelta(minutes=2)

    args = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    role_arn = _access_role(ctx, iam, base, bucket)

    source = _location(ctx, ds, bucket, role_arn, "/inbound/")
    target = _location(ctx, ds, bucket, role_arn, "/outbound/")
    missing_id = "loc-0f0f0f0f0f0f0f0f0"
    absent = source.rsplit("/", 1)[0] + "/" + missing_id

    refused_name = f"{base}-refused"
    got = _refusal(lambda: ds.create_task(
        SourceLocationArn=source, DestinationLocationArn=absent, Name=refused_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}]))
    assert got == ("InvalidRequestException", f"Location {missing_id} is not found."), (
        f"a task to a location that does not exist answered {got!r}"
    )

    kept_name = f"{base}-kept"
    task_arn = ds.create_task(
        SourceLocationArn=source, DestinationLocationArn=target, Name=kept_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TaskArn"]
    ctx.on_cleanup(_teardown(lambda: ds.delete_task(TaskArn=task_arn), "InvalidRequestException"))
    assert task_arn.startswith("arn:") and f":datasync:{ctx.region}:{ctx.account}:task/task-" in (
        task_arn), f"CreateTask returned an ARN of shape {task_arn.split(':')[2:4]!r}"

    described = ds.describe_task(TaskArn=task_arn)
    assert (described["TaskArn"], described["SourceLocationArn"],
            described["DestinationLocationArn"]) == (task_arn, source, target), (
        "DescribeTask of the returned ARN names other locations than the task was created with"
    )
    listed = _task_names(ds)
    assert listed.get(kept_name) == task_arn and refused_name not in listed, (
        f"ListTasks holds kept={kept_name in listed!r}, refused={refused_name in listed!r}"
    )

    wanted = {refused_name, kept_name}
    deadline = time.monotonic() + min(_HISTORY_BUDGET_S, (ctx.time_left() or 900.0) - 90)
    wait = 2
    while True:
        records, shapes = _create_task_records(ct, since, wanted)
        if set(records) == wanted:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history held CreateTask records for {len(records)} of the 2 task names "
                f"before the wait ran out; request member sets seen: {sorted(shapes)!r}"
            )
        time.sleep(wait)
        wait = min(wait * 2, _HISTORY_PAUSE_CAP_S)

    bad, good = records[refused_name], records[kept_name]
    assert len(bad) == 1 and len(good) == 1, (
        f"expected one record per call, got {len(bad)} refused and {len(good)} accepted"
    )
    assert (bad[0]["eventSource"], bad[0].get("errorCode")) == (
        "datasync.amazonaws.com", "InvalidRequestException"), (
        f"the refused record reads {bad[0]['eventSource']!r}, code {bad[0].get('errorCode')!r}"
    )
    shown = (good[0].get("responseElements") or {}).get("taskArn")
    assert good[0].get("errorCode") is None and shown == task_arn, (
        f"the accepted record carries code {good[0].get('errorCode')!r} and "
        f"{'the returned' if shown == task_arn else 'another'} task ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
