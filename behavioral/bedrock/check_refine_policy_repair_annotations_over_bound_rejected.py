"""refine-policy-repair-annotations-over-bound-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refine-policy-repair-annotations-over-bound-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_FINISHED = ("COMPLETED", "FAILED", "CANCELLED")
_CONTROL = 2


def _seed_definition():
    return {
        "version": "1.0",
        "types": [],
        "variables": [
            {"name": "guestCount", "type": "INT", "description": "Guests named on the booking."}
        ],
        "rules": [{"id": "GUEST0000001", "expression": "(> guestCount 0)"}],
    }


def _flag_annotations(count):
    return [
        {
            "addVariable": {
                "name": f"perk{n:03d}",
                "type": "BOOL",
                "description": f"Whether perk number {n} comes with the booking.",
            }
        }
        for n in range(count)
    ]


def _model_bound(client):
    """The documented maximum length of a repair annotation list, read from the service model."""
    shape = client.meta.service_model.shape_for("AutomatedReasoningPolicyAnnotationList")
    return int(shape.metadata["max"])


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the start to be refused, but it was accepted: {outcome!r}")


def _listed(bedrock, policy_arn):
    out, token = [], None
    while True:
        args = {"policyArn": policy_arn}
        if token:
            args["nextToken"] = token
        page = bedrock.list_automated_reasoning_policy_build_workflows(**args)
        out += [s["buildWorkflowId"] for s in page["automatedReasoningPolicyBuildWorkflowSummaries"]]
        token = page.get("nextToken")
        if not token:
            return out


def _settle(bedrock, policy_arn, wid, limit_s):
    deadline = time.monotonic() + limit_s
    while True:
        cur = bedrock.get_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=wid
        )
        if cur["status"] in _FINISHED:
            return cur
        if time.monotonic() > deadline:
            raise AssertionError(f"build workflow still {cur['status']!r} after {limit_s:.0f}s")
        time.sleep(2)


def _allowance(ctx):
    """The build's wait: 900 s, or what the runner has left less room for teardown."""
    left = ctx.time_left()
    return 900.0 if left is None else max(30.0, min(900.0, left - 120.0))


def _drop_workflow(bedrock, policy_arn, wid):
    """Delete the workflow once it has finished; a not-found means it is already gone."""
    try:
        cur = _settle(bedrock, policy_arn, wid, 300)
        bedrock.delete_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn, buildWorkflowId=wid, lastUpdatedAt=cur["updatedAt"]
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_policy(bedrock, policy_arn):
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=policy_arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A REFINE_POLICY build whose repair annotations far exceed the modelled list bound is refused
    with no workflow started, while a build with two annotations holds both annotated variables.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_AutomatedReasoningPolicyBuildWorkflowRepairContent.html
    """
    # Client-side checks are off so the over-long list reaches the service.
    raw = ctx.client("bedrock", config=Config(parameter_validation=False))
    bedrock = ctx.client("bedrock")
    bound = _model_bound(bedrock)
    policy_arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arover-"),
        description="Repair annotation list bound",
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(lambda arn=policy_arn: _drop_policy(bedrock, arn))

    def _begin(count):
        began = raw.start_automated_reasoning_policy_build_workflow(
            policyArn=policy_arn,
            buildWorkflowType="REFINE_POLICY",
            sourceContent={
                "policyDefinition": _seed_definition(),
                "workflowContent": {
                    "policyRepairAssets": {"annotations": _flag_annotations(count)}
                },
            },
        )
        ctx.on_cleanup(lambda w=began["buildWorkflowId"]: _drop_workflow(bedrock, policy_arn, w))
        return began

    over = _refused(lambda: _begin(2 * bound))
    assert over == ("ValidationException", (
        "1 validation error detected: Value at "
        "'sourceContent.workflowContent.policyRepairAssets.annotations' failed to satisfy "
        f"constraint: Member must have length less than or equal to {bound}"
    )), (
        f"twice the modelled bound of repair annotations gave {over!r}"
    )
    assert _listed(bedrock, policy_arn) == [], "the refused start left a build workflow behind"

    wid = _begin(_CONTROL)["buildWorkflowId"]
    done = _settle(bedrock, policy_arn, wid, _allowance(ctx))
    assert done["status"] == "COMPLETED", (
        f"a build with {_CONTROL} annotations ended {done['status']!r}, expected COMPLETED"
    )
    built = bedrock.get_automated_reasoning_policy_build_workflow_result_assets(
        policyArn=policy_arn, buildWorkflowId=wid, assetType="POLICY_DEFINITION"
    )["buildWorkflowAssets"]["policyDefinition"]
    names = sorted(v["name"] for v in built["variables"])
    expected = sorted(["guestCount"] + [f"perk{n:03d}" for n in range(_CONTROL)])
    assert names == expected, f"the built definition holds variables {names!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
