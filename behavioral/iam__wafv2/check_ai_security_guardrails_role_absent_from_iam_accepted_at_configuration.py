"""ai-security-guardrails-role-absent-from-iam-accepted-at-configuration."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ai-security-guardrails-role-absent-from-iam-accepted-at-configuration"
GROUP = "guardrails-role"
SERVICES = ["iam", "wafv2"]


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


def _refusal(fn) -> tuple[str, str]:
    """The error code and message ``fn`` raises; a success raises too, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _web_acl(name: str, role_arn: str) -> dict:
    vis = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False}
    return {
        "Name": name,
        "Scope": "REGIONAL",
        "DefaultAction": {"Allow": {}},
        "VisibilityConfig": {**vis, "MetricName": name},
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
        "Rules": [
            {
                "Name": "llm-traffic",
                "Priority": 10,
                "OverrideAction": {"Count": {}},
                "VisibilityConfig": {**vis, "MetricName": "llm-traffic"},
                "Statement": {
                    "ManagedRuleGroupStatement": {
                        "VendorName": "AWS",
                        "Name": "AWSManagedRulesAISecurityRuleSet",
                        "ManagedRuleGroupConfigs": [
                            {
                                "AWSManagedRulesAISecurityRuleSet": {
                                    "BedrockGuardrails": {
                                        "ProtectRequestAndResponse": {"RoleArn": role_arn}
                                    }
                                }
                            }
                        ],
                    }
                },
            }
        ],
    }


def _remove_acl(waf, name: str, acl_id: str) -> None:
    token = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
    waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token)


def _guardrails(waf, name: str, acl_id: str) -> dict:
    rule = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["WebACL"]["Rules"][0]
    cfg = rule["Statement"]["ManagedRuleGroupStatement"]["ManagedRuleGroupConfigs"][0]
    return cfg["AWSManagedRulesAISecurityRuleSet"]["BedrockGuardrails"]


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """WAF does not resolve the AI security guardrails role against IAM when the web ACL is saved:
    an ARN naming no IAM role is accepted and read back verbatim, the same as a live role's ARN.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-ai-security-role.html
    """
    iam = ctx.client("iam")
    waf = ctx.client("wafv2")

    live = ctx.unique_name("sim2real-xsvc-guard-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "wafv2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    live_arn = iam.create_role(
        RoleName=live,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=live), "NoSuchEntity"))

    # Same account and form as the live role, differing only in a name nobody created.
    missing = ctx.unique_name("sim2real-xsvc-noguard-")[:64]
    missing_arn = f"arn:aws:iam::{ctx.account}:role/{missing}"
    absent = f"The role with name {missing} cannot be found."
    code, message = _refusal(lambda: iam.get_role(RoleName=missing))
    assert (code, message) == ("NoSuchEntity", absent), (
        f"the never-created role read back as {code!r}: {message!r}"
    )

    live_name = ctx.unique_name("sim2real-xsvc-aisec-live-")[:128]
    live_id = waf.create_web_acl(**_web_acl(live_name, live_arn))["Summary"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: _remove_acl(waf, live_name, live_id), "WAFNonexistentItemException")
    )

    gone_name = ctx.unique_name("sim2real-xsvc-aisec-gone-")[:128]
    gone_id = waf.create_web_acl(**_web_acl(gone_name, missing_arn))["Summary"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: _remove_acl(waf, gone_name, gone_id), "WAFNonexistentItemException")
    )

    got_live = _guardrails(waf, live_name, live_id)
    assert got_live == {"ProtectRequestAndResponse": {"RoleArn": live_arn}}, (
        f"the web ACL naming the live role read back guardrails {got_live!r}"
    )
    got_gone = _guardrails(waf, gone_name, gone_id)
    assert got_gone == {"ProtectRequestAndResponse": {"RoleArn": missing_arn}}, (
        f"the web ACL naming a role absent from IAM read back guardrails {got_gone!r}"
    )
    code, message = _refusal(lambda: iam.get_role(RoleName=missing))
    assert code == "NoSuchEntity", f"saving the web ACL left the named role reading as {code!r}"
    assert message == absent, f"the role read after saving the web ACL gave {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
