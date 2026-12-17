"""ai-security-eleventh-distinct-guardrails-role-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ai-security-eleventh-distinct-guardrails-role-rejected"
GROUP = "guardrails-role"
SERVICES = ["iam", "wafv2"]

# A web ACL may name at most this many distinct roles across its AI security statements.
_ROLE_CAP = 10


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denied(fn) -> tuple[str, str]:
    """``fn``'s error code and message; it raises when ``fn`` succeeds, quoting the result."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused; it returned {out!r}")


def _statement(index: int, role_arn: str) -> dict:
    label = f"aisec-{index:02d}"
    return {
        "Name": label,
        "Priority": index,
        "OverrideAction": {"Count": {}},
        "VisibilityConfig": {
            "SampledRequestsEnabled": False,
            "CloudWatchMetricsEnabled": False,
            "MetricName": label,
        },
        "Statement": {
            "ManagedRuleGroupStatement": {
                "VendorName": "AWS",
                "Name": "AWSManagedRulesAISecurityRuleSet",
                "ManagedRuleGroupConfigs": [
                    {
                        "AWSManagedRulesAISecurityRuleSet": {
                            "BedrockGuardrails": {"ProtectRequestOnly": {"RoleArn": role_arn}}
                        }
                    }
                ],
            }
        },
    }


def _acl(name: str, role_arns: list[str]) -> dict:
    return {
        "Name": name,
        "Scope": "REGIONAL",
        "DefaultAction": {"Allow": {}},
        "Rules": [_statement(i, arn) for i, arn in enumerate(role_arns, start=1)],
        "VisibilityConfig": {
            "SampledRequestsEnabled": False,
            "CloudWatchMetricsEnabled": False,
            "MetricName": name,
        },
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


def _drop_acl(waf, name: str, acl_id: str) -> None:
    token = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
    waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token)


def _names(waf) -> set[str]:
    seen: set[str] = set()
    args: dict = {"Scope": "REGIONAL", "Limit": 100}
    while True:
        page = waf.list_web_acls(**args)
        seen.update(a["Name"] for a in page.get("WebACLs", []))
        if not page.get("NextMarker") or not page.get("WebACLs"):
            return seen
        args["NextMarker"] = page["NextMarker"]


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A web ACL names at most ten distinct IAM roles across its AI security statements: eleven
    statements sharing ten roles are accepted, and eleven statements with eleven roles are refused.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-ai-security-role.html
    """
    iam = ctx.client("iam")
    waf = ctx.client("wafv2")

    trust = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "wafv2.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )
    roles: list[str] = []
    for _ in range(_ROLE_CAP + 1):
        name = ctx.unique_name("sim2real-xsvc-aisec-r-")[:64]
        arn = iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=trust,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Role"]["Arn"]
        ctx.on_cleanup(
            _teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity")
        )
        roles.append(arn)
    assert len(set(roles)) == _ROLE_CAP + 1, f"expected 11 distinct role ARNs, got {roles!r}"

    # Control: eleven statements, the last reusing the first role, so ten distinct roles.
    shared_name = ctx.unique_name("sim2real-xsvc-aisec-ten-")[:128]
    shared = roles[:_ROLE_CAP] + [roles[0]]
    shared_id = waf.create_web_acl(**_acl(shared_name, shared))["Summary"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: _drop_acl(waf, shared_name, shared_id), "WAFNonexistentItemException")
    )
    read = waf.get_web_acl(Name=shared_name, Scope="REGIONAL", Id=shared_id)["WebACL"]
    stored = [
        r["Statement"]["ManagedRuleGroupStatement"]["ManagedRuleGroupConfigs"][0][
            "AWSManagedRulesAISecurityRuleSet"
        ]["BedrockGuardrails"]["ProtectRequestOnly"]["RoleArn"]
        for r in sorted(read["Rules"], key=lambda r: r["Priority"])
    ]
    assert stored == shared, f"the accepted web ACL read back roles {stored!r}, sent {shared!r}"

    # The one change: the eleventh statement names an eleventh distinct role.
    over_name = ctx.unique_name("sim2real-xsvc-aisec-eleven-")[:128]
    holder: dict = {}

    def _create_over():
        out = waf.create_web_acl(**_acl(over_name, roles))
        holder["id"] = out["Summary"]["Id"]
        ctx.on_cleanup(
            _teardown(
                lambda: _drop_acl(waf, over_name, holder["id"]), "WAFNonexistentItemException"
            )
        )
        return out

    code, message = _denied(_create_over)
    assert code == "WAFLimitsExceededException", (
        f"eleven distinct guardrails roles in one web ACL gave {code!r}: {message!r}"
    )
    limit_message = (
        "AWS WAF couldn’t perform the operation because you exceeded your resource limit"
    )
    assert message == limit_message, f"refusal message was {message!r}"
    assert over_name not in _names(waf), "the refused web ACL is listed anyway"
    assert shared_name in _names(waf), "the accepted ten-role web ACL is missing from the list"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
