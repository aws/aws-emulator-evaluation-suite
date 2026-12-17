"""third-build-workflow-on-policy-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "third-build-workflow-on-policy-rejected"
GROUP = "automated-reasoning"
SERVICES = ["bedrock"]

_DONE = {"COMPLETED", "FAILED", "CANCELLED"}
_PROBE_STARTS = 5

_DEFINITION = {
    "version": "1.0",
    "types": [],
    "variables": [
        {"name": "hasBoardingPass", "type": "BOOL", "description": "Whether the traveller holds a boarding pass."},
        {"name": "mayEnterGate", "type": "BOOL", "description": "Whether the traveller may enter the gate."},
    ],
    "rules": [{"id": "GATERULE0001", "expression": "(=> mayEnterGate hasBoardingPass)"}],
}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _refused_within(fn, budget_s: float) -> tuple[str, str]:
    """Poll until ``fn`` is refused, since a delete is only eventually visible to reads."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted build workflow still reads after {budget_s:.0f}s")
        time.sleep(2)


def _await_build(bedrock, arn: str, build_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        seen = bedrock.get_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=build_id)
        if seen["status"] in _DONE:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow still {seen['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _import(bedrock, arn: str) -> str:
    """Start an import build and return its id, shape-checked where AWS mints it."""
    build_id = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowType="IMPORT_POLICY", sourceContent={"policyDefinition": _DEFINITION}
    )["buildWorkflowId"]
    assert re.fullmatch(r"[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}", build_id), "a build workflow id is not a version-4 UUID"
    return build_id


def _build_ids(bedrock, arn: str) -> list[str]:
    ids: list[str] = []
    token = None
    while True:
        page = bedrock.list_automated_reasoning_policy_build_workflows(
            policyArn=arn, **({"nextToken": token} if token else {})
        )
        ids.extend(w["buildWorkflowId"] for w in page["automatedReasoningPolicyBuildWorkflowSummaries"])
        token = page.get("nextToken")
        if not token:
            return sorted(ids)


def _remove_policy(bedrock, arn: str, budget_s: float) -> None:
    """Delete the policy once none of its build workflows is still running."""
    try:
        for build_id in _build_ids(bedrock, arn):
            _await_build(bedrock, arn, build_id, budget_s)
        bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy holds a bounded number of build workflows: once it is full a further start is refused
    with the bound in the message and leaves no workflow, and after one finished workflow is deleted
    the identical start is accepted.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/create-automated-reasoning-policy.html
    """
    bedrock = ctx.client("bedrock")
    arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arcap-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["policyArn"]
    ctx.on_cleanup(lambda: _remove_policy(bedrock, arn, 240.0))
    pattern = rf"arn:aws:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}:automated-reasoning-policy/[a-z0-9]{{12}}"
    assert re.fullmatch(pattern, arn), "the created policy ARN does not have the automated-reasoning-policy shape"

    left = ctx.time_left()
    budget = max(60.0, ((600.0 if left is None else left) - 120.0) / (_PROBE_STARTS + 2))
    held: list[str] = []
    got = None
    for _ in range(_PROBE_STARTS):
        try:
            build_id = _import(bedrock, arn)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        done = _await_build(bedrock, arn, build_id, budget)
        assert done["status"] == "COMPLETED", f"an import build ended {done['status']!r}"
        held.append(build_id)
    assert got is not None, f"{_PROBE_STARTS} successive build starts on one policy were all accepted"
    assert held, f"the first build start on a fresh policy was refused with {got!r}"
    full = f"Exceeded maximum number of build workflows allowed: {len(held)}"
    assert got == ("ServiceQuotaExceededException", full), (
        f"the start after {len(held)} accepted build(s) gave {got!r}"
    )
    after = _build_ids(bedrock, arn)
    assert after == sorted(held), f"after the refused start the policy lists {len(after)} build workflow(s)"

    oldest = bedrock.get_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=held[0])
    bedrock.delete_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowId=held[0], lastUpdatedAt=oldest["updatedAt"]
    )
    gone = _refused_within(
        lambda: bedrock.get_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=held[0]),
        budget,
    )
    assert gone == ("ResourceNotFoundException", "Build WorkflowExecution not found"), f"reading the deleted build workflow gave {gone!r}"

    retry = _import(bedrock, arn)
    redone = _await_build(bedrock, arn, retry, budget)
    assert redone["status"] == "COMPLETED", f"the start accepted after the delete ended {redone['status']!r}"
    final = _build_ids(bedrock, arn)
    assert final == sorted([*held[1:], retry]), f"the policy finally lists {len(final)} build workflow(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
