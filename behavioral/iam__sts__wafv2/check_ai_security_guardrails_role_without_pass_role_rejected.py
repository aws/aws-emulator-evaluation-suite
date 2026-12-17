"""ai-security-guardrails-role-without-pass-role-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ai-security-guardrails-role-without-pass-role-rejected"
GROUP = "pass-role"
SERVICES = ["iam", "sts", "wafv2"]

_RULE_GROUP = "AWSManagedRulesAISecurityRuleSet"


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _ai_rule(guardrails: dict) -> dict:
    return {
        "Name": "ai-security",
        "Priority": 1,
        "Statement": {
            "ManagedRuleGroupStatement": {
                "VendorName": "AWS",
                "Name": _RULE_GROUP,
                "ManagedRuleGroupConfigs": [
                    {"AWSManagedRulesAISecurityRuleSet": {"BedrockGuardrails": guardrails}}
                ],
            }
        },
        "OverrideAction": {"None": {}},
        "VisibilityConfig": {
            "SampledRequestsEnabled": False,
            "CloudWatchMetricsEnabled": False,
            "MetricName": "ai-security",
        },
    }


def _acl_kwargs(name: str, guardrails: dict) -> dict:
    return {
        "Name": name,
        "Scope": "REGIONAL",
        "DefaultAction": {"Allow": {}},
        "Rules": [_ai_rule(guardrails)],
        "VisibilityConfig": {
            "SampledRequestsEnabled": False,
            "CloudWatchMetricsEnabled": False,
            "MetricName": name,
        },
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


def _delete_acl(waf, name: str, acl_id: str) -> None:
    lock = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
    waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=lock)


def _acl_names(waf) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {"Scope": "REGIONAL", "Limit": 100}
    while True:
        page = waf.list_web_acls(**kwargs)
        names.update(a["Name"] for a in page.get("WebACLs", []))
        marker = page.get("NextMarker")
        if not marker or not page.get("WebACLs"):
            return names
        kwargs["NextMarker"] = marker


def _create_role(iam, ctx, name: str, trust: dict, policy: dict) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"
        )
    )
    return arn


def _assume(sts, role_arn: str, session: str) -> dict:
    # A new role's trust takes a few seconds to become usable; no API reports when.
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {
                "aws_access_key_id": c["AccessKeyId"],
                "aws_secret_access_key": c["SecretAccessKey"],
                "aws_session_token": c["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A caller lacking iam:PassRole on the guardrails role cannot attach it to the AI security
    rule group, while a Disable configuration needs no role and succeeds; granting PassRole admits
    the identical request, and the web ACL then reads back the role.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-ai-security-role.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    waf = ctx.client("wafv2")

    guard_role = ctx.unique_name("sim2real-xsvc-aisec-")[:64]
    guard_arn = _create_role(
        iam,
        ctx,
        guard_role,
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "wafv2.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
                }
            ],
        },
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "bedrock:InvokeGuardrailChecks", "Resource": "*"}
            ],
        },
    )

    caller_role = ctx.unique_name("sim2real-xsvc-wafcaller-")[:64]
    waf_actions = {
        "Effect": "Allow",
        "Action": [
            "wafv2:CreateWebACL",
            "wafv2:GetWebACL",
            "wafv2:TagResource",
            "wafv2:ListWebACLs",
        ],
        "Resource": "*",
    }
    caller_arn = _create_role(
        iam,
        ctx,
        caller_role,
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                    "Action": "sts:AssumeRole",
                }
            ],
        },
        {"Version": "2012-10-17", "Statement": [waf_actions]},
    )

    creds = _assume(sts, caller_arn, "waf-caller")
    caller_waf = ctx.client("wafv2", creds=creds)

    # Positive control: Disable names no role, so no PassRole check runs for it.
    disabled_name = ctx.unique_name("sim2real-xsvc-aisec-off-")[:128]
    disabled = None
    for attempt in range(10):
        try:
            disabled = caller_waf.create_web_acl(**_acl_kwargs(disabled_name, {"Disable": {}}))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    assert disabled is not None, "the Disable configuration was never accepted"
    disabled_id = disabled["Summary"]["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda: _delete_acl(waf, disabled_name, disabled_id), "WAFNonexistentItemException"
        )
    )

    # The one broken thing: the same caller names a role it may not pass.
    named = ctx.unique_name("sim2real-xsvc-aisec-on-")[:128]
    request = _acl_kwargs(named, {"ProtectRequestOnly": {"RoleArn": guard_arn}})
    code, message = _error(lambda: caller_waf.create_web_acl(**request))
    assert code == "AccessDeniedException", (
        f"creating a web ACL naming a role the caller may not pass gave {code!r}: {message!r}"
    )
    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{caller_role}/waf-caller is not "
        f"authorized to perform: iam:PassRole on resource: {guard_arn} because no "
        "identity-based policy allows the iam:PassRole action"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    # The listing must show the accepted Disable web ACL before the refused one's absence counts.
    listed: set[str] = set()
    for attempt in range(10):
        listed = _acl_names(waf)
        if disabled_name in listed:
            break
        time.sleep(min(2 ** attempt, 20))
    assert disabled_name in listed, "the accepted Disable web ACL never appeared in ListWebACLs"
    assert named not in listed, "the refused web ACL was created anyway"

    # Restore: grant PassRole on exactly that role to the wafv2 service principal.
    iam.put_role_policy(
        RoleName=caller_role,
        PolicyName="inline",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    waf_actions,
                    {
                        "Effect": "Allow",
                        "Action": "iam:PassRole",
                        "Resource": guard_arn,
                        "Condition": {
                            "StringEquals": {"iam:PassedToService": "wafv2.amazonaws.com"}
                        },
                    },
                ],
            }
        ),
    )
    created = None
    for attempt in range(10):
        try:
            created = caller_waf.create_web_acl(**request)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    assert created is not None, "the identical request was never accepted after PassRole"
    created_id = created["Summary"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_acl(waf, named, created_id), "WAFNonexistentItemException")
    )

    acl = waf.get_web_acl(Name=named, Scope="REGIONAL", Id=created_id)["WebACL"]
    configs = acl["Rules"][0]["Statement"]["ManagedRuleGroupStatement"]["ManagedRuleGroupConfigs"]
    stored = configs[0]["AWSManagedRulesAISecurityRuleSet"]["BedrockGuardrails"]
    assert stored == {"ProtectRequestOnly": {"RoleArn": guard_arn}}, (
        f"the web ACL read back guardrails {stored!r}, not ProtectRequestOnly with the passed role"
    )
    off = waf.get_web_acl(Name=disabled_name, Scope="REGIONAL", Id=disabled_id)["WebACL"]
    off_cfg = off["Rules"][0]["Statement"]["ManagedRuleGroupStatement"]["ManagedRuleGroupConfigs"]
    off_stored = off_cfg[0]["AWSManagedRulesAISecurityRuleSet"]["BedrockGuardrails"]
    assert off_stored == {"Disable": {}}, f"the Disable web ACL read back {off_stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
