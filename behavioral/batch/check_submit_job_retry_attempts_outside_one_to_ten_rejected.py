"""submit-job-retry-attempts-outside-one-to-ten-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "submit-job-retry-attempts-outside-one-to-ten-rejected"
GROUP = "validation"
SERVICES = ["batch"]


def _refusal(fn) -> tuple[str, str, str]:
    """The (code, message, request id) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected SubmitJob to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SubmitJob refuses a retryStrategy override of 0 or 11 attempts with ClientException before
    it resolves the job definition; 1 and 10 pass that check and reach the definition lookup.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/job_retries.html
    """
    bat = ctx.client("batch")
    queue = ctx.unique_name("sim2real-batch-noqueue-")
    definition = ctx.unique_name("sim2real-batch-nodef-")

    def submit(attempts: int):
        return lambda: bat.submit_job(
            jobName=ctx.unique_name("attempts-"),
            jobQueue=queue,
            jobDefinition=definition,
            retryStrategy={"attempts": attempts},
        )

    for legal in (1, 10):
        code, message, _ = _refusal(submit(legal))
        got = (code, message)
        assert got == ("ClientException", f"JobDefinition name {definition} does not exist or is not in ACTIVE status."), (
            f"attempts={legal} is in range, so the never-registered definition should be the refusal; got {got!r}"
        )
    for illegal in (0, 11):
        code, message, request_id = _refusal(submit(illegal))
        got = (code, message)
        expected = (
            "ClientException",
            "Error executing request, Exception : RetryAttempts must be between 1 and 10, "
            f"RequestId: {request_id}",
        )
        assert got == expected, (
            f"attempts={illegal} is outside 1..10 and should be refused for that; got {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
