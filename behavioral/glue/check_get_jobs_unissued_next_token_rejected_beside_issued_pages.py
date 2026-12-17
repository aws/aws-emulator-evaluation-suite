"""get-jobs-unissued-next-token-rejected-beside-issued-pages."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-jobs-unissued-next-token-rejected-beside-issued-pages"
GROUP = "job"
SERVICES = ["glue", "iam", "s3"]

_SCRIPT = b"print('paging')\n"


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


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _create_job(glue, name: str, role_arn: str, script: str) -> None:
    """CreateJob, retried while the just-created role is not yet assumable by Glue."""
    for attempt in range(10):
        try:
            glue.create_job(
                Name=name, Role=role_arn,
                Command={"Name": "pythonshell", "PythonVersion": "3.9", "ScriptLocation": script},
                MaxCapacity=0.0625, Timeout=5, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """GetJobs pages of one job concatenate to the unpaged list with each job once, and a
    NextToken GetJobs never issued is refused while an issued one still pages.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_GetJobs.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-getjobs-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="paging.py", Body=_SCRIPT)

    role = ctx.unique_name("sim2real-getjobs-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_script = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/paging.py"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-script", PolicyDocument=json.dumps(read_script))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-script"),
                             "NoSuchEntity"))

    prefix = ctx.unique_name("sim2real-getjobs-")
    jobs = [f"{prefix}-{suffix}" for suffix in ("c", "a", "b")]
    for job in jobs:
        _create_job(glue, job, role_arn, f"s3://{bucket}/paging.py")
        ctx.on_cleanup(_teardown(lambda j=job: glue.delete_job(JobName=j), "EntityNotFoundException"))

    own = set(jobs)
    unpaged = [j["Name"] for p in glue.get_paginator("get_jobs").paginate() for j in p["Jobs"]]
    unpaged_own = [n for n in unpaged if n in own]
    assert sorted(unpaged_own) == sorted(jobs), f"the unpaged GetJobs listed {unpaged_own!r} of {jobs!r}"

    # Pages of one item, each request carrying the token the previous page issued.
    paged, token, last_token, last_page = [], None, None, []
    max_pages = len(unpaged) + 2
    for _ in range(max_pages):
        page = glue.get_jobs(MaxResults=1, **({"NextToken": token} if token else {}))
        assert len(page["Jobs"]) <= 1, f"MaxResults=1 returned {len(page['Jobs'])} jobs"
        names = [j["Name"] for j in page["Jobs"]]
        paged.extend(names)
        if token:
            last_token, last_page = token, names
        token = page.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError(
            f"GetJobs still issued a NextToken after {max_pages} pages of one job, "
            f"{len(unpaged)} jobs listed unpaged"
        )
    paged_own = [n for n in paged if n in own]
    assert paged_own == unpaged_own, (
        f"pages of one job gave {paged_own!r}, the unpaged list gave {unpaged_own!r}"
    )
    assert last_token is not None, "three jobs fitted on one page of MaxResults=1"

    try:
        refused = glue.get_jobs(MaxResults=1, NextToken="sim2real-unissued-token")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"GetJobs accepted a NextToken it never issued: {refused!r}")
    assert got == ("InvalidInputException", "Invalid pagination token."), (
        f"an unissued NextToken was refused with {got!r}"
    )

    # The token GetJobs did issue still pages after the refusal.
    resumed = [j["Name"] for j in glue.get_jobs(MaxResults=1, NextToken=last_token)["Jobs"]]
    assert resumed == last_page, f"an issued NextToken now returned {resumed!r}, first {last_page!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
