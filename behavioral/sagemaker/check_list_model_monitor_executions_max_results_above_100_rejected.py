"""list-model-monitor-executions-max-results-above-100-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-model-monitor-executions-max-results-above-100-rejected"
GROUP = "validation"
SERVICES = ["sagemaker"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an accepted call raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListModelMonitorExecutions accepts MaxResults=100, its documented maximum, and refuses 101
    with ValidationException; the same listing at 100 answers again after the refusal.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_ListModelMonitorExecutions.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-mmx-")

    def listing(size: int):
        resp = sm.list_model_monitor_executions(ModelMonitorConfigNameOrArn=name, MaxResults=size)
        return resp["ModelMonitorExecutionSummaries"], resp.get("NextToken")

    at_limit = listing(100)
    assert at_limit == ([], None), f"MaxResults=100 gave {at_limit!r}, expected an empty last page"

    got = _refusal(lambda: listing(101))
    want = (
        "ValidationException",
        "1 validation error detected: Value '101' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 100",
    )
    assert got == want, f"MaxResults=101 gave {got!r}, expected {want!r}"

    again = listing(100)
    assert again == ([], None), f"MaxResults=100 after the refusal gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
