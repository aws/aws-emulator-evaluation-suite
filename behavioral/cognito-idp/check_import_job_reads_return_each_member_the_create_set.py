"""import-job-reads-return-each-member-the-create-set."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-job-reads-return-each-member-the-create-set"
GROUP = "import-jobs"
SERVICES = ["cognito-idp"]

_JOB_ID = re.compile(r"^import-[0-9a-zA-Z-]+$")
_POOL_ID = re.compile(r"^[\w-]+_[0-9a-zA-Z]+$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _logging_role(ctx, iam) -> str:
    """A role Cognito may assume to write import-job logs; returns its ARN."""
    name = ctx.unique_name("sim2real-imp-logs-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cognito-idp.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    writes = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "logs:CreateLogGroup",
                "logs:CreateLogStream",
                "logs:DescribeLogStreams",
                "logs:PutLogEvents",
            ],
            "Resource": f"arn:{arn.split(':')[1]}:logs:{ctx.region}:{ctx.account}:log-group:/aws/cognito/*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="import-logs", PolicyDocument=json.dumps(writes))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="import-logs"), "NoSuchEntity"
    ))
    return arn


def _create_job(idp, **kwargs) -> dict:
    """CreateUserImportJob, retrying while a fresh role is not yet assumable by Cognito."""
    for attempt in range(8):
        try:
            return idp.create_user_import_job(**kwargs)["UserImportJob"]
        except ClientError as exc:
            # A just-created role takes a few seconds to become assumable.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


def _listed_jobs(idp, pool_id: str) -> dict:
    """Every import job of the pool, keyed by JobId, following PaginationToken."""
    jobs: dict = {}
    token = None
    for _ in range(20):
        kwargs = {"UserPoolId": pool_id, "MaxResults": 60}
        if token:
            kwargs["PaginationToken"] = token
        page = idp.list_user_import_jobs(**kwargs)
        for job in page.get("UserImportJobs", []):
            jobs[job["JobId"]] = job
        token = page.get("PaginationToken")
        if not token:
            return jobs
    raise AssertionError("ListUserImportJobs did not stop paginating within 20 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeUserImportJob and ListUserImportJobs return the JobName, UserPoolId,
    CloudWatchLogsRoleArn and PasswordHashingAlgorithm each create set, per job, and a
    job created without an algorithm reads back without one.
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    role_arn = _logging_role(ctx, iam)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-imp-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"
    ))
    assert _POOL_ID.fullmatch(pool_id), f"CreateUserPool returned an Id of unexpected shape: {pool_id!r}"

    hashed_name = ctx.unique_name("sim2real-imp-argon-")
    plain_name = ctx.unique_name("sim2real-imp-plain-")
    hashed = _create_job(
        idp, JobName=hashed_name, UserPoolId=pool_id, CloudWatchLogsRoleArn=role_arn,
        PasswordHashingAlgorithm="ARGON2ID",
    )
    assert _JOB_ID.fullmatch(hashed["JobId"]), f"JobId of unexpected shape: {hashed['JobId']!r}"
    assert hashed.get("PreSignedUrl", "").startswith("https://"), (
        f"the create answered no https upload URL: {hashed.get('PreSignedUrl')!r}"
    )
    plain = _create_job(
        idp, JobName=plain_name, UserPoolId=pool_id, CloudWatchLogsRoleArn=role_arn,
    )
    assert _JOB_ID.fullmatch(plain["JobId"]), f"JobId of unexpected shape: {plain['JobId']!r}"
    assert hashed["JobId"] != plain["JobId"], "two creates returned the same JobId"

    wanted = {
        hashed["JobId"]: {
            "JobName": hashed_name, "UserPoolId": pool_id,
            "CloudWatchLogsRoleArn": role_arn, "PasswordHashingAlgorithm": "ARGON2ID",
            "Status": "Created",
        },
        plain["JobId"]: {
            "JobName": plain_name, "UserPoolId": pool_id,
            "CloudWatchLogsRoleArn": role_arn, "PasswordHashingAlgorithm": None,
            "Status": "Created",
        },
    }
    fields = sorted(next(iter(wanted.values())))

    for job_id, expect in wanted.items():
        got = idp.describe_user_import_job(UserPoolId=pool_id, JobId=job_id)["UserImportJob"]
        seen = {f: got.get(f) for f in fields}
        assert seen == expect, f"DescribeUserImportJob {job_id!r}: expected {expect!r}, got {seen!r}"

    listed = _listed_jobs(idp, pool_id)
    assert set(listed) == set(wanted), (
        f"ListUserImportJobs returned job ids {sorted(listed)!r}, expected {sorted(wanted)!r}"
    )
    for job_id, expect in wanted.items():
        seen = {f: listed[job_id].get(f) for f in fields}
        assert seen == expect, f"ListUserImportJobs item {job_id!r}: expected {expect!r}, got {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
