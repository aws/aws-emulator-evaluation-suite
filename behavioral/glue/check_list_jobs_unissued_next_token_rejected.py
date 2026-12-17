"""list-jobs-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-jobs-unissued-next-token-rejected'
GROUP = 'pagination'
SERVICES = ['glue']

_FORGED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVk"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _job(glue, name: str, role_arn: str, script: str, marker: str) -> None:
    """CreateJob, retried while the new role is not yet visible to Glue."""
    for attempt in range(8):
        try:
            glue.create_job(
                Name=name, Role=role_arn, GlueVersion="5.0",
                Command={"Name": "pythonshell", "ScriptLocation": script, "PythonVersion": "3.9"},
                MaxCapacity=0.0625, Tags={"sim2real": CHECK, "token-scope": marker},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListJobs refuses a NextToken it never issued, while the token it did issue resumes the
    listing on the next page, so a client cannot page from a forged position.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-gluetok-")
    s3.create_bucket(Bucket=bucket,
                     CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="idle.py", Body=b"pass\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="idle.py"),
                             "NoSuchKey", "NoSuchBucket"))

    role = ctx.unique_name("sim2real-gluetok-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-script", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-script"), "NoSuchEntity"))

    marker = ctx.unique_name("tok-")
    jobs = [ctx.unique_name(f"sim2real-gluetok-j{i}-") for i in range(2)]
    for name in jobs:
        _job(glue, name, role_arn, f"s3://{bucket}/idle.py", marker)
        ctx.on_cleanup(_teardown(lambda n=name: glue.delete_job(JobName=n), "EntityNotFoundException"))

    scope = {"token-scope": marker}
    issued = None
    seen: list[str] = []
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        first = glue.list_jobs(Tags=scope, MaxResults=1)
        seen = list(first["JobNames"])
        issued = first.get("NextToken")
        if issued and seen:
            break
        time.sleep(2)
    assert issued and len(seen) == 1, (
        f"the first page at MaxResults=1 held {len(seen)} name(s) and "
        f"{'a' if issued else 'no'} NextToken, with two jobs tagged"
    )

    rest: list[str] = []
    token = issued
    for _ in range(10):
        page = glue.list_jobs(Tags=scope, MaxResults=1, NextToken=token)
        rest.extend(page["JobNames"])
        token = page.get("NextToken")
        if not token:
            break
    assert sorted(seen + rest) == sorted(jobs), (
        f"resuming from the issued token listed {sorted(seen + rest)!r}, expected both jobs"
    )

    got = _refusal(lambda: glue.list_jobs(Tags=scope, MaxResults=1, NextToken=_FORGED_TOKEN))
    assert got == ("InvalidInputException", "Invalid pagination token."), (
        f"ListJobs with a NextToken it never issued answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
