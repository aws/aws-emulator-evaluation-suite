"""get-triggers-small-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-triggers-small-pages-concatenate-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["glue", "iam", "s3"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _guarded(undo, *gone: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _drop_trigger(glue, name: str):
    """Delete the trigger and read until it is gone, so the job it starts outlives it."""

    def undo() -> None:
        try:
            glue.delete_trigger(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        deadline = time.monotonic() + 60
        while True:
            try:
                glue.get_trigger(Name=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "EntityNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"trigger {name!r} still readable 60 s after DeleteTrigger")
            time.sleep(2)

    return undo


def _drop_role(iam, role: str, policy: str):
    def undo() -> None:
        try:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        _guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()

    return undo


def _walk(glue, page_size):
    """Every page of GetTriggers as lists of names; ``page_size`` None sends no MaxResults."""
    pages, token = [], None
    for _ in range(500):
        kwargs = {}
        if page_size:
            kwargs["MaxResults"] = page_size
        if token:
            kwargs["NextToken"] = token
        page = glue.get_triggers(**kwargs)
        pages.append([t["Name"] for t in page.get("Triggers", [])])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError("GetTriggers still returned a NextToken after 500 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTriggers walked one trigger per page yields every created trigger exactly once, matching
    the default-page walk, so automation that pages through triggers neither skips nor repeats one.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_GetTriggers.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    base = ctx.unique_name("sim2real-trg-page-")

    bucket = base
    create = {"Bucket": bucket}
    # S3 refuses a LocationConstraint that names us-east-1, its default Region.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_guarded(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    key = "scripts/noop.py"
    s3.put_object(Bucket=bucket, Key=key, Body=b"print('noop')\n")
    ctx.on_cleanup(_guarded(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))

    role = f"{base}-role"
    policy = "read-job-script"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop_role(iam, role, policy))
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/{key}"}
            ],
        }),
    )

    job = f"{base}-job"
    glue.create_job(
        Name=job,
        Role=role_arn,
        Command={"Name": "pythonshell", "ScriptLocation": f"s3://{bucket}/{key}", "PythonVersion": "3.9"},
        MaxCapacity=0.0625,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_guarded(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    own = [f"{base}-t{i}" for i in range(3)]
    for name in own:
        glue.create_trigger(
            Name=name, Type="ON_DEMAND", Actions=[{"JobName": job}], Tags={"sim2real": CHECK}
        )
        ctx.on_cleanup(_drop_trigger(glue, name))

    deadline = time.monotonic() + 60
    while True:
        unpaged = [n for page in _walk(glue, None) for n in page]
        if set(own) <= set(unpaged):
            break
        if time.monotonic() > deadline:
            missing = sorted(set(own) - set(unpaged))
            raise AssertionError(f"{len(missing)} created triggers never appeared in GetTriggers")
        time.sleep(2)

    pages = _walk(glue, 1)
    oversized = [len(p) for p in pages if len(p) > 1]
    assert not oversized, f"MaxResults=1 returned pages of sizes {oversized!r}"
    paged = [n for page in pages for n in page]
    repeated = sorted({n for n in paged if paged.count(n) > 1})
    assert not repeated, f"{len(repeated)} triggers appeared on more than one page: {repeated!r}"
    paged_own = [n for n in paged if n in own]
    assert sorted(paged_own) == sorted(own), (
        f"the one-per-page walk yielded {sorted(paged_own)!r} of the created {sorted(own)!r}"
    )
    prefix = f"{base}-t"
    paged_mine = sorted(n for n in paged if n.startswith(prefix))
    unpaged_mine = sorted(n for n in unpaged if n.startswith(prefix))
    assert paged_mine == unpaged_mine, (
        f"the one-per-page walk yielded {paged_mine!r}, the default-page walk {unpaged_mine!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
