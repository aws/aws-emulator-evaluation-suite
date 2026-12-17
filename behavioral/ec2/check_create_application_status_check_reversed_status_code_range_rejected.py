"""create-application-status-check-reversed-status-code-range-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-status-check-reversed-status-code-range-rejected"
GROUP = "application-status-checks"
SERVICES = ["ec2"]

_PORT = 8472


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create(ec2, label: str, matcher: str) -> dict:
    return ec2.create_application_status_check(
        Protocol="http",
        Port=_PORT,
        Path="/ready",
        StatusCodeMatcher=matcher,
        Aggregation="excluded",
        TagSpecifications=[
            {"ResourceType": "application-status-check", "Tags": [{"Key": "sim2real", "Value": label}]}
        ],
    )["ApplicationStatusCheck"]


def _labelled(ec2, label: str) -> list[str]:
    """Ids of every listed check that carries this run's tag."""
    ids: list[str] = []
    kwargs: dict = {}
    while True:
        page = ec2.describe_application_status_checks(**kwargs)
        for c in page.get("ApplicationStatusChecks", []):
            if any(t.get("Key") == "sim2real" and t.get("Value") == label for t in c.get("Tags") or []):
                ids.append(c["ApplicationStatusCheckId"])
        token = page.get("NextToken")
        if not token:
            return ids
        kwargs = {"NextToken": token}


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CreateApplicationStatusCheck refuses a StatusCodeMatcher range whose first code exceeds the
    second and creates nothing, while the same range written low-to-high is accepted as given.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateApplicationStatusCheck.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-asc-range-")

    control = _create(ec2, label, "200-299")
    control_id = control["ApplicationStatusCheckId"]
    assert re.fullmatch(r"asc-[0-9a-f]{8,17}", control_id), (
        f"the accepted check's id has shape {control_id!r}, expected asc- and 8 to 17 hex digits"
    )
    ctx.on_cleanup(
        _teardown(
            lambda cid=control_id: ec2.delete_application_status_check(ApplicationStatusCheckId=cid),
            "InvalidApplicationStatusCheckId.NotFound",
        )
    )
    assert control["StatusCodeMatcher"] == "200-299", (
        f"the accepted range came back as {control['StatusCodeMatcher']!r}, expected '200-299'"
    )

    reversed_range = "299-200"
    refused = None
    try:
        made = _create(ec2, label, reversed_range)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        made_id = made["ApplicationStatusCheckId"]
        ctx.on_cleanup(
            _teardown(
                lambda cid=made_id: ec2.delete_application_status_check(ApplicationStatusCheckId=cid),
                "InvalidApplicationStatusCheckId.NotFound",
            )
        )
        raise AssertionError(f"a reversed range 299-200 was accepted: {made!r}")
    expected = (
        "InvalidParameterValue",
        f"Invalid value '{reversed_range}' for parameter StatusCodeMatcher. Range start must be less than end.",
    )
    assert refused == expected, (
        f"a reversed range 299-200 was refused with {refused!r}"
    )

    left = ctx.time_left()
    left = 120.0 if left is None else left
    end = time.monotonic() + max(10.0, min(60.0, left - 30.0))
    seen = _labelled(ec2, label)
    while control_id not in seen and time.monotonic() < end:
        time.sleep(2)
        seen = _labelled(ec2, label)
    assert seen == [control_id], (
        f"checks carrying this run's tag were {len(seen)} (control listed: {control_id in seen}); "
        f"expected only the accepted control"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
