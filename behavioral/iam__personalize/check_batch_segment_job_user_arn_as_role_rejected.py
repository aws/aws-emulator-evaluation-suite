"""batch-segment-job-user-arn-as-role-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-segment-job-user-arn-as-role-rejected"
GROUP = "batch-segment-validation"
SERVICES = ["iam", "personalize"]

_TRUSTS_PERSONALIZE = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "personalize.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBatchSegmentJob takes only an IAM role ARN as roleArn: the ARN IAM returns for a user
    is refused with ValidationException, while the ARN of a role passes validation.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_CreateBatchSegmentJob.html
    """
    iam = ctx.client("iam")
    ps = ctx.client("personalize")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    role_name = ctx.unique_name("sim2real-xsvc-segrole-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUSTS_PERSONALIZE, Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    user_name = ctx.unique_name("sim2real-xsvc-seguser-")
    user_arn = iam.create_user(UserName=user_name, Tags=tag)["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=user_name: iam.delete_user(UserName=n), "NoSuchEntity"))

    assert role_arn.endswith(f":role/{role_name}"), f"CreateRole returned an ARN of shape {role_arn!r}"
    assert user_arn.endswith(f":user/{user_name}"), f"CreateUser returned an ARN of shape {user_arn!r}"

    solution = ctx.unique_name("sim2real-xsvc-segsol-")
    version_arn = f"arn:aws:personalize:{ctx.region}:{ctx.account}:solution/{solution}/9f8e7d6c"
    bucket = ctx.unique_name("sim2real-xsvc-segio-").lower()
    job = ctx.unique_name("sim2real-xsvc-segjob-")

    def create(principal_arn: str):
        return lambda: ps.create_batch_segment_job(
            jobName=job,
            solutionVersionArn=version_arn,
            jobInput={"s3DataSource": {"path": f"s3://{bucket}/in/users.json"}},
            jobOutput={"s3DataDestination": {"path": f"s3://{bucket}/out/"}},
            roleArn=principal_arn,
        )

    got = _refusal(create(user_arn))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'roleArn' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: "
        "arn:([a-z\\d-]+):iam::\\d{12}:role/?[a-zA-Z_0-9+=,.@\\-_/]+",
    ), f"a user ARN as roleArn was answered {got!r}"

    # The same request with the role's ARN gets past validation to the solution version lookup.
    got = _refusal(create(role_arn))
    assert got == (
        "ResourceNotFoundException", f"The given solution does not exist: {version_arn}"
    ), f"the role ARN as roleArn was answered {got!r}"

    job_arn = f"arn:aws:personalize:{ctx.region}:{ctx.account}:batch-segment-job/{job}"
    got = _refusal(lambda: ps.describe_batch_segment_job(batchSegmentJobArn=job_arn))
    assert got == (
        "ResourceNotFoundException", f"The given batch segment job does not exist: {job_arn}"
    ), f"DescribeBatchSegmentJob after both refusals was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
