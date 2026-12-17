"""list-triggers-single-item-pages-concatenate-to-tagged-listing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-triggers-single-item-pages-concatenate-to-tagged-listing"
GROUP = "pagination"
SERVICES = ["glue"]

_TRIGGER_COUNT = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where only the named not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])


def _job_role(ctx, iam, bucket: str) -> str:
    """A Glue-trusted role that may read only this check's script object."""
    name = ctx.unique_name("sim2real-trgpage-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-script", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-script"), "NoSuchEntity"))
    return arn


def _create_job(glue, name: str, role_arn: str, script: str) -> None:
    """CreateJob, retried while the new role is not yet accepted (IAM propagation)."""
    delay = 1.0
    for attempt in range(8):
        try:
            glue.create_job(
                Name=name, Role=role_arn, GlueVersion="5.0", WorkerType="G.1X",
                NumberOfWorkers=2, Command={"Name": "glueetl", "ScriptLocation": script},
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)


def _tagged_names(glue, tag_filter: dict) -> list[str]:
    """Every trigger name the Tags-filtered listing returns, following NextToken to the end."""
    names: list[str] = []
    kwargs: dict = {"Tags": tag_filter}
    while True:
        page = glue.list_triggers(**kwargs)
        names.extend(page["TriggerNames"])
        token = page.get("NextToken")
        if not token:
            return names
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTriggers walked one trigger per page under a tag filter returns, page by page, exactly
    the triggers the unpaged filtered listing returns, each once, so paging loses or repeats none.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-trgpage-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="noop.py", Body=b"print('noop')\n")
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))

    role_arn = _job_role(ctx, iam, bucket)
    job = ctx.unique_name("sim2real-trgpage-job-")
    _create_job(glue, job, role_arn, f"s3://{bucket}/noop.py")
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    run_tag = ctx.unique_name("set-")
    tag_filter = {"sim2real-set": run_tag}
    own: set[str] = set()
    for i in range(_TRIGGER_COUNT):
        trig = f"{job}-t{i}"
        glue.create_trigger(
            Name=trig, Type="ON_DEMAND", Actions=[{"JobName": job}],
            Tags={"sim2real": CHECK, "sim2real-set": run_tag},
        )
        ctx.on_cleanup(_teardown(lambda t=trig: glue.delete_trigger(Name=t),
                                 "EntityNotFoundException"))
        own.add(trig)

    # The tag-filtered listing may lag the creates; poll until it shows all three.
    deadline = time.monotonic() + 90
    unpaged = _tagged_names(glue, tag_filter)
    while set(unpaged) != own:
        assert time.monotonic() < deadline, (
            f"the tag-filtered ListTriggers never converged to the {len(own)} created triggers; "
            f"last answer held {sorted(unpaged)!r}"
        )
        time.sleep(2)
        unpaged = _tagged_names(glue, tag_filter)
    assert len(unpaged) == len(own), (
        f"the unpaged filtered listing repeated a name: {sorted(unpaged)!r}"
    )

    pages: list[list[str]] = []
    kwargs: dict = {"Tags": tag_filter, "MaxResults": 1}
    # A filtered page may come back empty with a token, so the walk bound is generous.
    for _ in range(30):
        page = glue.list_triggers(**kwargs)
        pages.append(page["TriggerNames"])
        token = page.get("NextToken")
        if not token:
            break
        kwargs["NextToken"] = token
    else:
        raise AssertionError(f"paging with MaxResults=1 had not ended after {len(pages)} pages: "
                             f"{pages!r}")

    oversized = [p for p in pages if len(p) > 1]
    assert not oversized, f"a page held more than MaxResults=1 names: {oversized!r}"
    walked = [name for p in pages for name in p]
    assert len(walked) == len(set(walked)), f"a trigger came back on two pages: {pages!r}"
    assert sorted(walked) == sorted(unpaged), (
        f"the single-item pages {pages!r} do not concatenate to the unpaged listing "
        f"{sorted(unpaged)!r}"
    )
    assert set(walked) == own, (
        f"paging returned {sorted(walked)!r}, expected exactly the created {sorted(own)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
