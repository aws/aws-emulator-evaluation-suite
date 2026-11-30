"""create-workflow-rejects-a-wait-step-timeout-above-seven-days."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workflow-rejects-a-wait-step-timeout-above-seven-days"
GROUP = "workflow-validation"
SERVICES = ["imagebuilder"]

_SEVEN_DAYS_S = 604800


def _document(timeout_s: int) -> str:
    """A one-step TEST workflow pausing for an external decision for ``timeout_s`` seconds."""
    return "\n".join([
        "name: longpause",
        "description: waits for a reviewer",
        "schemaVersion: 1.0",
        "steps:",
        "  - name: ReviewerGate",
        "    action: WaitForAction",
        "    onFailure: Abort",
        f"    timeoutSeconds: {timeout_s}",
    ])


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _builds(ib, version_arn: str) -> list[str]:
    arns: list[str] = []
    kwargs = {"workflowVersionArn": version_arn}
    while True:
        page = ib.list_workflow_build_versions(**kwargs)
        arns += [row["arn"] for row in page["workflowSummaryList"]]
        if not page.get("nextToken"):
            return arns
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A WaitForAction step may wait at most seven days: 604800 s is stored, 604801 s is refused
    and leaves no build behind, so a step can never outlive the documented maximum.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/userguide/wfdoc-step-actions.html
    """
    ib = ctx.client("imagebuilder")
    at_limit = ctx.unique_name("sim2real-behav-wfto-")
    over = ctx.unique_name("sim2real-behav-wfto-")

    def create(name: str, timeout_s: int):
        resp = ib.create_workflow(
            name=name,
            semanticVersion="1.0.0",
            type="TEST",
            data=_document(timeout_s),
            clientToken=str(uuid.uuid4()),
            tags={"sim2real": CHECK},
        )
        arn = resp["workflowBuildVersionArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: ib.delete_workflow(workflowBuildVersionArn=a),
                                 "ResourceNotFoundException"))
        return resp

    kept = create(at_limit, _SEVEN_DAYS_S)["workflowBuildVersionArn"]
    stored = ib.get_workflow(workflowBuildVersionArn=kept)["workflow"]
    assert f"timeoutSeconds: {_SEVEN_DAYS_S}" in stored["data"], (
        f"the 604800 s workflow should store its timeout, got {stored['data']!r}"
    )

    got = _refusal(lambda: create(over, _SEVEN_DAYS_S + 1))
    want = (
        "The value supplied for parameter 'data' is not valid. YAML parse error: "
        f"data.steps[0].timeoutSeconds must be smaller than or equal to {_SEVEN_DAYS_S}"
    )
    assert got == ("InvalidParameterValueException", want), (
        f"a 604801 s wait step gave {got!r}"
    )

    prefix = f"arn:aws:imagebuilder:{ctx.region}:{ctx.account}:workflow/test"
    assert _builds(ib, f"{prefix}/{over}/1.0.0") == [], "the refused workflow left a build behind"
    assert _builds(ib, f"{prefix}/{at_limit}/1.0.0") == [kept], (
        "the accepted workflow should list exactly its one build"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
