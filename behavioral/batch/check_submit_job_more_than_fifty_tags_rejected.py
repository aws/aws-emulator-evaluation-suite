"""submit-job-more-than-fifty-tags-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "submit-job-more-than-fifty-tags-rejected"
GROUP = "validation"
SERVICES = ["batch"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected SubmitJob to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SubmitJob refuses 51 job tags with BadRequestException before it resolves the job
    definition, while exactly 50 tags pass that check and reach the definition lookup.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/using-tags.html
    """
    bat = ctx.client("batch")
    queue = ctx.unique_name("sim2real-batch-noqueue-")
    definition = ctx.unique_name("sim2real-batch-nodef-")

    def submit(count: int):
        job_tags = {f"probe-{i:02d}": f"value-{i:02d}" for i in range(count)}
        return lambda: bat.submit_job(
            jobName=ctx.unique_name("tags-"),
            jobQueue=queue,
            jobDefinition=definition,
            tags=job_tags,
        )

    got = _refusal(submit(50))
    assert got == ("ClientException", f"JobDefinition name {definition} does not exist or is not in ACTIVE status."), (
        f"50 tags is the documented maximum, so the never-registered definition should be the refusal; "
        f"got {got!r}"
    )
    got = _refusal(submit(51))
    assert got == ("BadRequestException", "The resultant tag set must not have more than 50 user tags."), (
        f"51 tags is one past the maximum of 50 and should be refused for that; got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
