"""fidelity-report-build-without-definition-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fidelity-report-build-without-definition-rejected"
GROUP = "build-workflow-assets"
SERVICES = ["bedrock"]

_DOC_BYTES = (
    "Parking garage rules.\n"
    "A car with an electric badge may use a charging bay.\n"
    "A car without an electric badge may not use a charging bay.\n"
).encode("utf-8")

_DEFINITION = {
    "version": "1.0",
    "types": [],
    "variables": [
        {"name": "hasElectricBadge", "type": "BOOL", "description": "Whether the car shows an electric badge."},
        {"name": "usesChargingBay", "type": "BOOL", "description": "Whether the car parks in a charging bay."},
    ],
    "rules": [{"id": "CHARGEBAY001", "expression": "(=> usesChargingBay hasElectricBadge)"}],
}

_OVER = {"COMPLETED", "FAILED", "CANCELLED"}


def _status(bedrock, arn, wid):
    return bedrock.get_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=wid)["status"]


def _finish(ctx, bedrock, arn, wid, margin_s):
    """Final build status, polled for as long as the check has time left beyond ``margin_s``."""
    left = ctx.time_left()
    limit = time.monotonic() + (900.0 if left is None else left) - margin_s
    while True:
        now = _status(bedrock, arn, wid)
        if now in _OVER:
            return now
        if time.monotonic() > limit:
            raise AssertionError(f"fidelity build still {now!r} when time ran out")
        time.sleep(2)


def _wind_down(ctx, bedrock, arn, wid) -> None:
    try:
        if _status(bedrock, arn, wid) not in _OVER:
            bedrock.cancel_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=wid)
        _finish(ctx, bedrock, arn, wid, 5.0)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove_policy(bedrock, arn) -> None:
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _builds(bedrock, arn) -> list:
    found = []
    for page in bedrock.get_paginator("list_automated_reasoning_policy_build_workflows").paginate(policyArn=arn):
        found.extend(page["automatedReasoningPolicyBuildWorkflowSummaries"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a policy with no definition, a GENERATE_FIDELITY_REPORT build sent without one is refused
    and starts nothing; the same request carrying a definition builds a report on the document.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/create-automated-reasoning-policy.html
    """
    bedrock = ctx.client("bedrock")
    arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arfid-"),
        description="parking garage rules",
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(lambda: _remove_policy(bedrock, arn))

    document = {"document": _DOC_BYTES, "documentContentType": "txt", "documentName": "garage.txt"}
    reports_on = {"generateFidelityReportContent": {"documents": [document]}}

    def start(source):
        return bedrock.start_automated_reasoning_policy_build_workflow(
            policyArn=arn, buildWorkflowType="GENERATE_FIDELITY_REPORT", sourceContent=source
        )

    try:
        leaked = start({"workflowContent": reports_on})
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda: _wind_down(ctx, bedrock, arn, leaked["buildWorkflowId"]))
        raise AssertionError("a fidelity build with no definition on the policy or in the request was started")
    assert refusal == ("ValidationException", "Invalid content for workflow type."), (
        f"the build without a definition was refused with {refusal!r}"
    )
    assert _builds(bedrock, arn) == [], "the refused request left a build workflow on the policy"

    wid = start({"policyDefinition": _DEFINITION, "workflowContent": reports_on})["buildWorkflowId"]
    ctx.on_cleanup(lambda: _wind_down(ctx, bedrock, arn, wid))
    ended = _finish(ctx, bedrock, arn, wid, 60.0)
    assert ended == "COMPLETED", f"the build with a definition ended {ended!r}"
    report = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=arn, buildWorkflowId=wid, assetType="FIDELITY_REPORT"
    )["buildWorkflowAssets"]["fidelityReport"]
    cited = [(d["documentName"], d["documentHash"]) for d in report["documentSources"]]
    assert cited == [("garage.txt", hashlib.sha256(_DOC_BYTES).hexdigest())], f"the report cites {cited!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
