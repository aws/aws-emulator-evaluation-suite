"""get-solution-metrics-unknown-version-not-found."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-solution-metrics-unknown-version-not-found"
GROUP = "solution-versions"
SERVICES = ["personalize"]


def _answer(call) -> tuple[str, str, int]:
    """``(code, message, http status)`` of the refusal ``call`` raises; a success raises."""
    try:
        reply = call()
    except ClientError as err:
        return (
            err.response["Error"]["Code"],
            err.response["Error"]["Message"],
            err.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"expected a refusal but the call returned {reply!r}")


def _group_gone(pz, arn: str, wait_s: float = 45.0) -> None:
    """Delete the dataset group, then poll until describe answers ResourceNotFoundException."""
    try:
        pz.delete_dataset_group(datasetGroupArn=arn)
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + wait_s
    while time.monotonic() < stop:
        try:
            pz.describe_dataset_group(datasetGroupArn=arn)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"the dataset group was still described {wait_s:.0f} s after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetSolutionMetrics for a solution version that does not exist is refused with
    ResourceNotFoundException (HTTP 400), as DescribeSolutionVersion is; a dataset group ARN
    is refused with InvalidInputException instead.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_GetSolutionMetrics.html
    """
    pz = ctx.client("personalize")
    group_name = ctx.unique_name("sim2real-gsmdg-")
    group_arn = pz.create_dataset_group(
        name=group_name, tags=[{"tagKey": "sim2real", "tagValue": CHECK}]
    )["datasetGroupArn"]
    ctx.on_cleanup(lambda a=group_arn: _group_gone(pz, a))
    shape = re.fullmatch(
        rf"arn:(aws[a-z-]*):personalize:{re.escape(ctx.region)}:{ctx.account}:"
        rf"dataset-group/{re.escape(group_name)}",
        group_arn,
    )
    assert shape, f"CreateDatasetGroup returned ARN {group_arn!r}, not the dataset-group ARN form"

    solution = ctx.unique_name("sim2real-gsmsol-")
    version_arn = (
        f"arn:{shape.group(1)}:personalize:{ctx.region}:{ctx.account}:"
        f"solution/{solution}/0a1b2c3d"
    )

    metrics = _answer(lambda: pz.get_solution_metrics(solutionVersionArn=version_arn))
    want = ("ResourceNotFoundException", f"The given solution does not exist: {version_arn}", 400)
    assert metrics == want, f"GetSolutionMetrics answered {metrics!r}, expected {want!r}"

    described = _answer(lambda: pz.describe_solution_version(solutionVersionArn=version_arn))
    want = ("ResourceNotFoundException", f"Resource Arn {version_arn} does not exist.", 400)
    assert described == want, f"DescribeSolutionVersion answered {described!r}, expected {want!r}"

    # An existing ARN of another resource type is refused as invalid, not as missing.
    wrong_type = _answer(lambda: pz.get_solution_metrics(solutionVersionArn=group_arn))
    want = ("InvalidInputException", f"The given solution ARN is invalid: {group_arn}", 400)
    assert wrong_type == want, f"a dataset group ARN was answered {wrong_type!r}, expected {want!r}"

    # A dataset group can take longer to delete than a teardown is allowed to wait.
    left = ctx.time_left()
    cap = 150.0 if left is None else max(20.0, min(150.0, left - 70.0))
    _group_gone(pz, group_arn, wait_s=cap)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
