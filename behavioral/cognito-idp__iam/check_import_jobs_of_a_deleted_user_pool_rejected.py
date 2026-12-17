"""import-jobs-of-a-deleted-user-pool-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-jobs-of-a-deleted-user-pool-rejected"
GROUP = "user-import"
SERVICES = ["cognito-idp", "iam"]

def _gone(undo, *codes):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _logging_role(ctx, iam):
    """A role Cognito may assume to write import-job logs to CloudWatch Logs; returns its ARN."""
    name = ctx.unique_name("sim2real-xsvc-impdel-logs-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cognito-idp.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:DescribeLogStreams",
                       "logs:PutLogEvents"],
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/cognito/*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="import-logs", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="import-logs"),
                         "NoSuchEntity"))
    return arn


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


def _new_pool(ctx, idp):
    """A user pool deleted at the end, unless the check deletes it first."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-impdel-up-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    return pool_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a user pool takes its import jobs with it: listing or describing them is refused
    as a missing pool, while the same logging role still creates a job in another pool.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-using-import-tool.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")

    role_arn = _logging_role(ctx, iam)
    doomed = _new_pool(ctx, idp)
    job_id = idp.create_user_import_job(
        UserPoolId=doomed, JobName="doomed-batch", CloudWatchLogsRoleArn=role_arn,
    )["UserImportJob"]["JobId"]

    described = idp.describe_user_import_job(UserPoolId=doomed, JobId=job_id)["UserImportJob"]
    assert (described["JobId"], described["UserPoolId"], described["Status"]) == (
        job_id, doomed, "Created",
    ), f"DescribeUserImportJob returned {described!r} for the job just created"
    listed = [j["JobId"] for j in
              idp.list_user_import_jobs(UserPoolId=doomed, MaxResults=60)["UserImportJobs"]]
    assert listed == [job_id], f"the live pool lists {len(listed)} job(s), expected its one job"

    idp.delete_user_pool(UserPoolId=doomed)
    missing = ("ResourceNotFoundException", f"User pool {doomed} does not exist.")

    got_list = _refusal(lambda: idp.list_user_import_jobs(UserPoolId=doomed, MaxResults=60))
    assert got_list == missing, f"listing jobs of the deleted pool was answered {got_list!r}"
    got_describe = _refusal(lambda: idp.describe_user_import_job(UserPoolId=doomed, JobId=job_id))
    assert got_describe == missing, (
        f"describing a job of the deleted pool was answered {got_describe!r}"
    )

    # The refusal belongs to the pool, not to the role or the operation.
    survivor = _new_pool(ctx, idp)
    fresh = idp.create_user_import_job(
        UserPoolId=survivor, JobName="survivor-batch", CloudWatchLogsRoleArn=role_arn,
    )["UserImportJob"]
    assert fresh["CloudWatchLogsRoleArn"] == role_arn and fresh["JobId"] != job_id, (
        "a job in a new pool must carry the same role and a new JobId; "
        f"same role={fresh['CloudWatchLogsRoleArn'] == role_arn}, reused id={fresh['JobId'] == job_id}"
    )
    relisted = [j["JobId"] for j in
                idp.list_user_import_jobs(UserPoolId=survivor, MaxResults=60)["UserImportJobs"]]
    assert relisted == [fresh["JobId"]], (
        f"the new pool lists {len(relisted)} job(s); the deleted pool's job must not carry over"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
