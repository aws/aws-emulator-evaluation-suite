"""import-policy-unknown-definition-format-version-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-policy-unknown-definition-format-version-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_VARIABLES = [
    {
        "name": "hasTicket",
        "type": "BOOL",
        "description": "True when the visitor has bought a ticket for the museum.",
    },
    {
        "name": "mayEnterGallery",
        "type": "BOOL",
        "description": "True when the visitor is let into the main gallery.",
    },
]
_RULES = [{"id": "MUSEUMRULE01", "expression": "(=> mayEnterGallery hasTicket)"}]


def _definition(format_version):
    return {"version": format_version, "types": [], "variables": _VARIABLES, "rules": _RULES}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An IMPORT_POLICY build whose policyDefinition names an unknown format version is refused
    and starts no workflow; the same definition at format version 1.0 imports and completes.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/create-automated-reasoning-policy.html
    """
    bedrock = ctx.client("bedrock")
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arp-fmtver-"),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(lambda: _retire_policy(bedrock, policy_arn))

    refused = _refusal(
        lambda: bedrock.start_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn,
            buildWorkflowType="IMPORT_POLICY",
            sourceContent={"policyDefinition": _definition("2.0")},
        )
    )
    want = ("ValidationException", "Unrecognized version")
    assert refused == want, f"import at format version 2.0: expected {want!r}, got {refused!r}"

    listed = _workflows(bedrock, policy_arn)
    assert listed == [], f"expected the refused import to start no build workflow, got {listed!r}"

    started = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=policy_arn,
        buildWorkflowType="IMPORT_POLICY",
        sourceContent={"policyDefinition": _definition("1.0")},
    )
    workflow_id = started["buildWorkflowId"]
    final = _wait_terminal(ctx, bedrock, policy_arn, workflow_id)
    assert final["status"] == "COMPLETED", (
        f"expected the 1.0 import to complete, it ended as {final['status']!r}"
    )
    assert [w["buildWorkflowId"] for w in _workflows(bedrock, policy_arn)] == [workflow_id], (
        "expected exactly the accepted import to be listed for the policy"
    )

    asset = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=policy_arn, buildWorkflowId=workflow_id, assetType="POLICY_DEFINITION"
    )["buildWorkflowAssets"]["policyDefinition"]
    names = sorted(v["name"] for v in asset["variables"])
    assert names == ["hasTicket", "mayEnterGallery"], (
        f"expected the imported definition to carry the two variables sent, got {names!r}"
    )
    # The service pretty-prints expressions, so they are compared with whitespace collapsed.
    rules = [(r["id"], " ".join(r["expression"].split())) for r in asset["rules"]]
    assert rules == [(_RULES[0]["id"], _RULES[0]["expression"])], (
        f"expected the imported definition to carry the one rule sent, got {asset['rules']!r}"
    )


def _workflows(bedrock, policy_arn):
    found, token = [], None
    while True:
        kwargs = {"policyArn": policy_arn}
        if token:
            kwargs["nextToken"] = token
        page = bedrock.list_automated_reasoning_policy_build_workflows(**kwargs)
        found.extend(page["automatedReasoningPolicyBuildWorkflowSummaries"])
        token = page.get("nextToken")
        if not token:
            return found


def _wait_terminal(ctx, bedrock, policy_arn, workflow_id):
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, (300.0 if left is None else left) - 60.0)
    while True:
        seen = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=workflow_id
        )
        if seen["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow still {seen['status']!r} at the deadline")
        time.sleep(2)


def _retire_policy(bedrock, policy_arn):
    """Cancel any build still running, then force-delete the policy with everything it holds."""
    try:
        for summary in _workflows(bedrock, policy_arn):
            if summary["status"] not in ("COMPLETED", "FAILED", "CANCELLED"):
                bedrock.cancel_automated_reasoning_policy_build_workflow(
                    policyArn=policy_arn, buildWorkflowId=summary["buildWorkflowId"]
                )
        bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is an assertion failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {answer!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
