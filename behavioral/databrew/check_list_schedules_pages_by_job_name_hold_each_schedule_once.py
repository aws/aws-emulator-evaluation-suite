"""list-schedules-pages-by-job-name-hold-each-schedule-once."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schedules-pages-by-job-name-hold-each-schedule-once"
GROUP = "pagination"
SERVICES = ["databrew"]

# One firing in January 2099: the schedules exist only to be listed.
_CRON = "cron(15 4 1 1 ? 2099)"


def _guarded(action, *gone: str):
    """A cleanup step; it tolerates only the resource's own not-found codes."""

    def _step() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _step


def _empty_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _with_fresh_role(fn):
    """A role just created is refused by DataBrew until IAM propagates it; retry that only."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            unpropagated = (err.get("Code") == "AccessDeniedException"
                            or "not a trusted entity" in err.get("Message", ""))
            if not unpropagated or attempt == 7:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20))
    raise AssertionError("role retry loop fell through")


def _schedules_for(db, job: str, size: int) -> tuple[list, list]:
    got, sizes, token = [], [], None
    for _ in range(30):
        kwargs = {"JobName": job, "MaxResults": size}
        if token:
            kwargs["NextToken"] = token
        page = db.list_schedules(**kwargs)
        sizes.append(len(page["Schedules"]))
        got.extend(page["Schedules"])
        token = page.get("NextToken")
        if not token:
            return got, sizes
    raise AssertionError(f"ListSchedules for one job kept paging past 30 pages of {size}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListSchedules filtered by JobName and paged with MaxResults=1 returns every schedule naming
    that job exactly once and no schedule that omits it, matching the unpaged answer.

    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_ListSchedules.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    db = ctx.client("databrew")

    bucket = ctx.unique_name("sim2real-dbsched-").lower()
    req = {"Bucket": bucket}
    # S3 refuses a us-east-1 LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_guarded(lambda: _empty_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/visits.csv", Body=b"page,hits\nhome,12\nfaq,3\n")

    role = ctx.unique_name("sim2real-dbsched-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "databrew.amazonaws.com"}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole answered an ARN of unexpected form: {role_arn!r}")
    iam.put_role_policy(
        RoleName=role, PolicyName="bucket-io",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                           "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
        }),
    )
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_policy(RoleName=role, PolicyName="bucket-io"),
                            "NoSuchEntity"))

    dataset = ctx.unique_name("sim2real-dbsched-ds-")
    db.create_dataset(
        Name=dataset, Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "in/visits.csv"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_guarded(lambda: db.delete_dataset(Name=dataset), "ResourceNotFoundException"))

    job = ctx.unique_name("sim2real-dbsched-job-")
    _with_fresh_role(lambda: db.create_profile_job(
        Name=job, DatasetName=dataset, RoleArn=role_arn,
        OutputLocation={"Bucket": bucket, "Key": "profile/"},
        MaxCapacity=2, Timeout=10, Tags={"sim2real": CHECK},
    ))
    ctx.on_cleanup(_guarded(lambda: db.delete_job(Name=job), "ResourceNotFoundException"))

    scheduled = set()
    for i in range(3):
        sched = ctx.unique_name(f"sim2real-dbsched-s{i}-")
        db.create_schedule(Name=sched, JobNames=[job], CronExpression=_CRON,
                           Tags={"sim2real": CHECK})
        ctx.on_cleanup(_guarded(lambda n=sched: db.delete_schedule(Name=n),
                                "ResourceNotFoundException"))
        scheduled.add(sched)
    loose = ctx.unique_name("sim2real-dbsched-loose-")
    db.create_schedule(Name=loose, CronExpression=_CRON, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_guarded(lambda: db.delete_schedule(Name=loose), "ResourceNotFoundException"))

    def _members(entries) -> list:
        return sorted((e["Name"], tuple(e["JobNames"]), e["CronExpression"]) for e in entries)

    expected = sorted((n, (job,), _CRON) for n in scheduled)
    paged, sizes = _schedules_for(db, job, 1)
    assert max(sizes) <= 1, f"a MaxResults=1 page held more than one schedule: {sizes!r}"
    names = [s["Name"] for s in paged]
    assert sorted(names) == sorted(scheduled), (
        f"paged ListSchedules for the job gave {len(names)} entries ({len(set(names))} distinct, "
        f"job-less schedule included: {loose in names}), expected its 3 schedules once each")
    assert _members(paged) == expected, (
        f"paged entries read back as {_members(paged)!r}, expected {expected!r}")

    whole, _ = _schedules_for(db, job, 100)
    whole_names = [s["Name"] for s in whole]
    assert loose not in whole_names, "unpaged ListSchedules for the job held the job-less schedule"
    assert _members(whole) == _members(paged), (
        f"unpaged entries {_members(whole)!r} differ from the paged ones {_members(paged)!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
