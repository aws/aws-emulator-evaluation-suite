"""list-triggers-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-triggers-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["glue"]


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTriggers refuses a NextToken it never issued instead of answering a page, while the
    token it did issue for the same tag-filtered listing resumes it at the second trigger.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-trgtok-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="idle.py", Body=b"print('idle')\n")
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-trgtok-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="script-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="script-read"), "NoSuchEntity"))

    job = ctx.unique_name("sim2real-trgtok-job-")
    _create_job(glue, job, role_arn, f"s3://{bucket}/idle.py")
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    marker = ctx.unique_name("grp-")
    created = []
    for suffix in ("a", "b"):
        trig = f"{job}-{suffix}"
        glue.create_trigger(Name=trig, Type="ON_DEMAND", Actions=[{"JobName": job}],
                            Tags={"sim2real": CHECK, "sim2real-grp": marker})
        ctx.on_cleanup(_teardown(lambda t=trig: glue.delete_trigger(Name=t),
                                 "EntityNotFoundException"))
        created.append(trig)
    tag_filter = {"sim2real-grp": marker}

    # The positive control: an issued token resumes the listing. Poll while the tag index catches up.
    deadline = time.monotonic() + 90
    while True:
        first = glue.list_triggers(Tags=tag_filter, MaxResults=1)
        if first["TriggerNames"] and first.get("NextToken"):
            rest = glue.list_triggers(Tags=tag_filter, MaxResults=1, NextToken=first["NextToken"])
            walked = first["TriggerNames"] + rest["TriggerNames"]
            if sorted(walked) == sorted(created):
                break
        assert time.monotonic() < deadline, (
            f"the issued token never resumed the listing to both triggers; last first page "
            f"{first!r}"
        )
        time.sleep(2)

    forged = base64.b64encode(json.dumps({"offset": 1, "filter": marker}).encode()).decode()
    for token in (forged, "not-a-token!"):
        code, message = _refusal(
            lambda t=token: glue.list_triggers(Tags=tag_filter, MaxResults=1, NextToken=t))
        assert (code, message) == ("InvalidInputException", "Invalid pagination token."), (
            f"the never-issued NextToken {token!r} was answered with {(code, message)!r}"
        )

    again = glue.list_triggers(Tags=tag_filter, MaxResults=1, NextToken=first["NextToken"])
    assert sorted(first["TriggerNames"] + again["TriggerNames"]) == sorted(created), (
        f"after the refusal the issued token resumed to {again['TriggerNames']!r}, not the "
        f"second of {sorted(created)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
