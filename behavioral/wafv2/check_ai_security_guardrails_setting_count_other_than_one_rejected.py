"""ai-security-guardrails-setting-count-other-than-one-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ai-security-guardrails-setting-count-other-than-one-rejected"
GROUP = "ai-security"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_GROUP_NAME = "AWSManagedRulesAISecurityRuleSet"
_EXACTLY_ONE = (
    "Error reason: EXACTLY_ONE_CONDITION_REQUIRED, field: BEDROCK_GUARDRAILS, "
    "parameter: BedrockGuardrails"
)


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but AWS answered {answer!r}")


def _ai_rule(guardrails: dict) -> dict:
    """One rule running the AI security managed group, counted only, with ``guardrails``."""
    quiet = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False}
    return {
        "Name": "ai-endpoints",
        "Priority": 1,
        "OverrideAction": {"Count": {}},
        "VisibilityConfig": {**quiet, "MetricName": "aiendpoints"},
        "Statement": {
            "ManagedRuleGroupStatement": {
                "VendorName": "AWS",
                "Name": _GROUP_NAME,
                "ManagedRuleGroupConfigs": [
                    {_GROUP_NAME: {"BedrockGuardrails": guardrails}}
                ],
            }
        },
    }


def _acl_names(waf) -> set[str]:
    """Every regional web ACL name in the account, every page read."""
    names: set[str] = set()
    marker = None
    while True:
        page = waf.list_web_acls(Scope=_SCOPE, Limit=100, **({"NextMarker": marker} if marker else {}))
        names.update(acl["Name"] for acl in page["WebACLs"])
        marker = page.get("NextMarker")
        if not marker or not page["WebACLs"]:
            return names


def _drop_if_created(waf, name: str) -> None:
    """Delete a web ACL named ``name`` should a refused create have made one after all."""
    marker = None
    while True:
        page = waf.list_web_acls(Scope=_SCOPE, Limit=100, **({"NextMarker": marker} if marker else {}))
        for acl in page["WebACLs"]:
            if acl["Name"] == name:
                try:
                    waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl["Id"], LockToken=acl["LockToken"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
                        raise
                return
        marker = page.get("NextMarker")
        if not marker or not page["WebACLs"]:
            return


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The AI security rule group's BedrockGuardrails takes exactly one setting: a web ACL naming
    none, or Disable beside ProtectRequestOnly, fails WAFInvalidParameterException and is not made.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_BedrockGuardrails.html
    """
    waf = ctx.client("wafv2")
    role_arn = f"arn:aws:iam::{ctx.account}:role/{ctx.unique_name('sim2real-aisec-guard-')[:64]}"

    # The legal neighbours: each single setting alone is a valid rule WAF can size.
    singles = {"Disable": {"Disable": {}}, "ProtectRequestOnly": {"ProtectRequestOnly": {"RoleArn": role_arn}}}
    for label, guardrails in singles.items():
        sized = waf.check_capacity(Scope=_SCOPE, Rules=[_ai_rule(guardrails)])["Capacity"]
        assert isinstance(sized, int) and sized > 0, f"CheckCapacity sized the {label}-only rule {sized!r}"

    quiet = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False}
    cases = {
        "none": {},
        "two": {"Disable": {}, "ProtectRequestOnly": {"RoleArn": role_arn}},
    }
    for label, guardrails in cases.items():
        name = ctx.unique_name(f"sim2real-aisec-{label}-")[:128]
        ctx.on_cleanup(lambda n=name: _drop_if_created(waf, n))
        got = _refused(lambda n=name, g=guardrails: waf.create_web_acl(
            Name=n, Scope=_SCOPE, DefaultAction={"Allow": {}},
            VisibilityConfig={**quiet, "MetricName": "aisecacl"},
            Rules=[_ai_rule(g)], Tags=[{"Key": "sim2real", "Value": CHECK}],
        ))
        assert got == ("WAFInvalidParameterException", _EXACTLY_ONE), (
            f"BedrockGuardrails with {label} settings answered {got!r}"
        )
        listed = _acl_names(waf)
        assert name not in listed, f"the refused web ACL with {label} settings was listed anyway"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
