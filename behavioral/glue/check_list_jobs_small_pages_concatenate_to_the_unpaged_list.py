"""list-jobs-small-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-jobs-small-pages-concatenate-to-the-unpaged-list'
GROUP = 'pagination'
SERVICES = ['glue']

_JOB_COUNT = 3
_PAGE_SIZE = 2
_MAX_CALLS = 60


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


def _make_role(ctx, iam, bucket: str) -> str:
    role = ctx.unique_name("sim2real-gluepg-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    reads = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="script-read", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="script-read"), "NoSuchEntity"))
    return arn


def _create_job(glue, name: str, role_arn: str, script: str, marker: str) -> None:
    """CreateJob, retried while the new role is not yet visible to Glue."""
    for attempt in range(8):
        try:
            glue.create_job(
                Name=name, Role=role_arn, GlueVersion="5.0",
                Command={"Name": "pythonshell", "ScriptLocation": script, "PythonVersion": "3.9"},
                MaxCapacity=0.0625, Tags={"sim2real": CHECK, "page-marker": marker},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))


def _walk(glue, marker: str, page_size: int | None) -> list[list[str]]:
    """Every page ListJobs returns for the marker tag, following NextToken to the end."""
    pages: list[list[str]] = []
    kwargs: dict = {"Tags": {"page-marker": marker}}
    if page_size is not None:
        kwargs["MaxResults"] = page_size
    for _ in range(_MAX_CALLS):
        resp = glue.list_jobs(**kwargs)
        pages.append(list(resp["JobNames"]))
        token = resp.get("NextToken")
        if not token:
            return pages
        kwargs["NextToken"] = token
    raise AssertionError(f"ListJobs still returned a NextToken after {_MAX_CALLS} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListJobs paged two at a time yields every tagged job exactly once, and the pages together
    equal the listing taken without a page size, so no job is lost or repeated across pages.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-gluepg-")
    s3.create_bucket(Bucket=bucket,
                     CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="noop.py", Body=b"print('noop')\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="noop.py"),
                             "NoSuchKey", "NoSuchBucket"))
    script = f"s3://{bucket}/noop.py"

    role_arn = _make_role(ctx, iam, bucket)
    marker = ctx.unique_name("pg-")
    names = [ctx.unique_name(f"sim2real-gluepg-job{i}-") for i in range(_JOB_COUNT)]
    for name in names:
        _create_job(glue, name, role_arn, script, marker)
        ctx.on_cleanup(_teardown(lambda n=name: glue.delete_job(JobName=n), "EntityNotFoundException"))

    deadline = time.monotonic() + 60
    while True:
        unpaged = [n for page in _walk(glue, marker, None) for n in page]
        if set(unpaged) == set(names) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(unpaged) == sorted(names), (
        f"the unpaged tagged listing held {len(unpaged)} name(s), {len(set(unpaged) & set(names))} "
        f"of the {_JOB_COUNT} jobs created: {unpaged!r}"
    )

    pages = _walk(glue, marker, _PAGE_SIZE)
    oversized = [p for p in pages if len(p) > _PAGE_SIZE]
    assert not oversized, f"pages larger than MaxResults={_PAGE_SIZE}: {oversized!r}"
    paged = [n for page in pages for n in page]
    assert len(paged) == len(set(paged)), f"a job name appeared on two pages: {pages!r}"
    assert set(paged) == set(unpaged), (
        f"the paged names {sorted(paged)!r} differ from the unpaged names {sorted(unpaged)!r}"
    )
    non_empty = [p for p in pages if p]
    assert len(non_empty) >= 2, (
        f"{_JOB_COUNT} jobs at MaxResults={_PAGE_SIZE} came back on {len(non_empty)} non-empty "
        f"page(s): {pages!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
