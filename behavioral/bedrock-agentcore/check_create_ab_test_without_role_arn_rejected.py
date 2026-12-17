"""create-ab-test-without-role-arn-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ab-test-without-role-arn-rejected"
GROUP = "ab-tests"
SERVICES = ["bedrock-agentcore"]


def _refusal(ctx, agentcore, request):
    """(code, message) of the refused CreateABTest; an accepted one is deleted and fails the check."""
    try:
        made = agentcore.create_ab_test(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda aid=made["abTestId"]: agentcore.delete_ab_test(abTestId=aid))
    raise AssertionError(f"CreateABTest was accepted with status {made['status']!r}")


def _test_names(agentcore):
    names = []
    token = None
    for _ in range(30):
        page = agentcore.list_ab_tests(**({"nextToken": token} if token else {}))
        names.extend(t["name"] for t in page.get("abTests", []))
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListABTests still paging after 30 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateABTest sent without roleArn is refused because the member is null, while the same
    request carrying a roleArn passes that check and is refused for the role it names instead.
    """
    # The SDK refuses a missing required member locally, so the request is sent unvalidated.
    agentcore = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))
    prefix = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}"
    stem = ctx.unique_name("s2rab").replace("-", "")[:20]
    request = {
        "name": f"{stem}x",
        "gatewayArn": f"{prefix}:gateway/{stem.lower()}-0000000000",
        "variants": [
            {"name": "C", "weight": 50, "variantConfiguration": {"target": {"name": "control-target"}}},
            {"name": "T1", "weight": 50, "variantConfiguration": {"target": {"name": "trial-target"}}},
        ],
        "evaluationConfig": {
            "onlineEvaluationConfigArn": f"{prefix}:online-evaluation-config/{stem}-0000000000"
        },
        "tags": {"sim2real": CHECK},
    }

    without = _refusal(ctx, agentcore, request)
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'roleArn' failed to satisfy constraint: "
        "Member must not be null",
    )
    assert without == want, f"CreateABTest without roleArn gave {without!r}, expected {want!r}"

    # The neighbour names a role this account never created, so only the role check can refuse it.
    with_role = _refusal(
        ctx, agentcore, {**request, "roleArn": f"arn:aws:iam::{ctx.account}:role/{stem}-absent"}
    )
    want_role = (
        "ValidationException",
        "Unable to assume the provided IAM role. Verify the role exists and its trust policy "
        "allows bedrock-agentcore.amazonaws.com to assume it.",
    )
    assert with_role == want_role, f"CreateABTest with a roleArn gave {with_role!r}, expected {want_role!r}"

    names = _test_names(agentcore)
    assert request["name"].lower() not in names and request["name"] not in names, (
        "a refused CreateABTest left an A/B test of that name in ListABTests"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
