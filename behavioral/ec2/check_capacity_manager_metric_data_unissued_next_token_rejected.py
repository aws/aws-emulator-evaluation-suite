"""capacity-manager-metric-data-unissued-next-token-rejected."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-manager-metric-data-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["ec2"]

_BAD_TOKEN_MESSAGE = "The pagination token isn't valid."
_DRY_RUN_MESSAGE = "Request would have succeeded, but DryRun flag is set."


def _refusal(fn):
    """``(code, message, http_status)`` of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], err.get("Message"), status
    raise AssertionError(f"expected the metric query to be refused, it returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:metrics", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A metric-data NextToken the service never issued, or an empty one, is refused as an invalid
    pagination token, while DryRun's permission answer comes first and the request without the
    token is never refused for its token.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetCapacityManagerMetricData.html
    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-pagination.html
    """
    ec2 = ctx.client("ec2")

    hour = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    query = {
        "StartTime": hour - timedelta(hours=3),
        "EndTime": hour,
        "Period": 3600,
        "MetricNames": ["reservation-total-count"],
        "MaxResults": 10,
    }
    # A token built from this run's own unique name cannot be one the service handed out.
    forged = base64.b64encode(ctx.unique_name("sim2real-cm-page-").encode()).decode()

    code, message, _ = _refusal(lambda: ec2.get_capacity_manager_metric_data(DryRun=True, **query))
    assert code == "DryRunOperation", f"a DryRun of the untokened query answered {code!r}"
    assert message == _DRY_RUN_MESSAGE, f"the DryRun answer said {message!r}"

    code, message, _ = _refusal(
        lambda: ec2.get_capacity_manager_metric_data(DryRun=True, NextToken=forged, **query))
    assert code == "DryRunOperation", (
        f"a DryRun carrying an unissued NextToken answered {code!r}, not the permission answer")
    assert message == _DRY_RUN_MESSAGE, f"the DryRun answer with the token said {message!r}"

    for label, token in (("an unissued", forged), ("an empty", "")):
        code, message, status = _refusal(
            lambda token=token: ec2.get_capacity_manager_metric_data(NextToken=token, **query))
        assert code == "InvalidPaginationToken", f"{label} NextToken answered {code!r}"
        assert message == _BAD_TOKEN_MESSAGE, f"{label} NextToken's refusal said {message!r}"
        assert status == 400, f"{label} NextToken was refused with HTTP {status!r}, not 400"

    # The legal neighbour: the identical query with no token is not refused for a token.
    try:
        ec2.get_capacity_manager_metric_data(**query)
        untokened = None
    except ClientError as exc:
        untokened = exc.response["Error"]["Code"]
    assert untokened != "InvalidPaginationToken", (
        "the identical query without a NextToken was refused as InvalidPaginationToken")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
