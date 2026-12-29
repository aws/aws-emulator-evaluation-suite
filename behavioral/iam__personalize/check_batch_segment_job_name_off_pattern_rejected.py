"""batch-segment-job-name-off-pattern-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-segment-job-name-off-pattern-rejected"
GROUP = "batch-segment-validation"
SERVICES = ["iam", "personalize"]

_PATTERN_REFUSAL = (
    "1 validation error detected: Value at 'jobName' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: ^[a-zA-Z0-9][a-zA-Z0-9\\-_]*"
)
_PERSONALIZE_TRUST = json.dumps({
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


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _listed_job_names(ctx, ps) -> set[str]:
    """Every batch segment job name in the Region, paged to the end."""
    names: set[str] = set()
    kwargs: dict = {}
    while (ctx.time_left() or 900.0) > 30:
        page = ps.list_batch_segment_jobs(**kwargs)
        names.update(j["jobName"] for j in page["batchSegmentJobs"])
        if not page.get("nextToken"):
            return names
        kwargs = {"nextToken": page["nextToken"]}
    raise AssertionError("ListBatchSegmentJobs was still paging when the check's time ran out")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBatchSegmentJob, given a valid IAM role, refuses a jobName that starts with or holds a
    character outside [a-zA-Z0-9-_] with ValidationException; a legal name passes validation.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_CreateBatchSegmentJob.html
    """
    iam = ctx.client("iam")
    ps = ctx.client("personalize")

    role_name = ctx.unique_name("sim2real-xsvc-bsj-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_PERSONALIZE_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert role_arn.endswith(f":role/{role_name}"), f"CreateRole returned an ARN of shape {role_arn!r}"

    solution = ctx.unique_name("sim2real-xsvc-bsj-sol-")
    version_arn = f"arn:aws:personalize:{ctx.region}:{ctx.account}:solution/{solution}/0a1b2c3d"
    bucket = ctx.unique_name("sim2real-xsvc-bsj-io-").lower()

    def create(name: str):
        return lambda: ps.create_batch_segment_job(
            jobName=name,
            solutionVersionArn=version_arn,
            jobInput={"s3DataSource": {"path": f"s3://{bucket}/users.json"}},
            jobOutput={"s3DataDestination": {"path": f"s3://{bucket}/segments/"}},
            roleArn=role_arn,
        )

    # The control: a legal name gets past validation to the solution version lookup.
    legal = ctx.unique_name("sim2real-xsvc-bsj-")
    got = _refused(create(legal))
    assert got == (
        "ResourceNotFoundException", f"The given solution does not exist: {version_arn}"
    ), f"a legal jobName was answered {got!r}, expected the missing solution version"

    leading = "-" + legal
    got = _refused(create(leading))
    assert got == ("ValidationException", _PATTERN_REFUSAL), (
        f"a jobName starting with '-' was answered {got!r}"
    )

    inner = legal.replace("-", ".", 1)
    got = _refused(create(inner))
    assert got == ("ValidationException", _PATTERN_REFUSAL), (
        f"a jobName holding '.' was answered {got!r}"
    )

    listed = _listed_job_names(ctx, ps)
    made = {legal, leading, inner} & listed
    assert not made, f"ListBatchSegmentJobs lists refused job names {sorted(made)!r}"

    job_arn = f"arn:aws:personalize:{ctx.region}:{ctx.account}:batch-segment-job/{leading}"
    got = _refused(lambda: ps.describe_batch_segment_job(batchSegmentJobArn=job_arn))
    assert got == (
        "ResourceNotFoundException", f"The given batch segment job does not exist: {job_arn}"
    ), f"DescribeBatchSegmentJob on the refused name was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
