"""ai-security-update-to-guardrails-role-without-pass-role-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ai-security-update-to-guardrails-role-without-pass-role-rejected"
GROUP = "pass-role"
SERVICES = ["iam", "sts", "wafv2"]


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


def _refused(fn) -> tuple[str, str]:
    """Return the code and message of ``fn``'s refusal; raise if it goes through."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused, but it returned {answer!r}")


def _rules(guardrails: dict) -> list[dict]:
    return [
        {
            "Name": "genai-endpoints",
            "Priority": 0,
            "OverrideAction": {"Count": {}},
            "VisibilityConfig": {
                "SampledRequestsEnabled": False,
                "CloudWatchMetricsEnabled": False,
                "MetricName": "genai-endpoints",
            },
            "Statement": {
                "ManagedRuleGroupStatement": {
                    "VendorName": "AWS",
                    "Name": "AWSManagedRulesAISecurityRuleSet",
                    "ManagedRuleGroupConfigs": [
                        {"AWSManagedRulesAISecurityRuleSet": {"BedrockGuardrails": guardrails}}
                    ],
                }
            },
        }
    ]


def _visibility(name: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": name}


def _current(waf, name: str, acl_id: str) -> tuple[dict, dict, str]:
    """The stored guardrails, the stored default action and the lock token of the web ACL."""
    out = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)
    stmt = out["WebACL"]["Rules"][0]["Statement"]["ManagedRuleGroupStatement"]
    guard = stmt["ManagedRuleGroupConfigs"][0]["AWSManagedRulesAISecurityRuleSet"]
    return guard["BedrockGuardrails"], out["WebACL"]["DefaultAction"], out["LockToken"]


def _remove(waf, name: str, acl_id: str) -> None:
    lock = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
    waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=lock)


def _put_policy(iam, role: str, statements: list[dict]) -> None:
    iam.put_role_policy(
        RoleName=role,
        PolicyName="waf-caller",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )


def _until_admitted(fn):
    """Call ``fn`` until IAM stops answering AccessDeniedException for a fresh grant (bounded)."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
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
    """UpdateWebACL also checks iam:PassRole: switching a Disable AI security rule group to a
    guardrails role the caller may not pass is refused and leaves the web ACL as it was, its
    default action included.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-ai-security-role.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    waf = ctx.client("wafv2")

    target_role = ctx.unique_name("sim2real-xsvc-guardrole-")[:64]
    target_arn = iam.create_role(
        RoleName=target_role,
        AssumeRolePolicyDocument=json.dumps(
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
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=target_role), "NoSuchEntity"))

    editor = ctx.unique_name("sim2real-xsvc-wafeditor-")[:64]
    editor_arn = iam.create_role(
        RoleName=editor,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=editor), "NoSuchEntity"))
    waf_only = {
        "Effect": "Allow",
        "Action": ["wafv2:GetWebACL", "wafv2:UpdateWebACL"],
        "Resource": "*",
    }
    _put_policy(iam, editor, [waf_only])
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=editor, PolicyName="waf-caller"),
            "NoSuchEntity",
        )
    )

    acl_name = ctx.unique_name("sim2real-xsvc-aisec-upd-")[:128]
    acl_id = waf.create_web_acl(
        Name=acl_name,
        Scope="REGIONAL",
        DefaultAction={"Allow": {}},
        Rules=_rules({"Disable": {}}),
        VisibilityConfig=_visibility(acl_name),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: _remove(waf, acl_name, acl_id), "WAFNonexistentItemException")
    )

    def _assume():
        c = sts.assume_role(RoleArn=editor_arn, RoleSessionName="acl-editor")["Credentials"]
        return {
            "aws_access_key_id": c["AccessKeyId"],
            "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"],
        }

    creds = None
    for attempt in range(10):
        try:
            creds = _assume()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    assert creds is not None, "the editor role could not be assumed"
    editor_waf = ctx.client("wafv2", creds=creds)

    # Control: the editor can read the web ACL and rewrite it with no role named.
    _, _, lock = _until_admitted(lambda: _current(editor_waf, acl_name, acl_id))
    editor_waf.update_web_acl(
        Name=acl_name,
        Scope="REGIONAL",
        Id=acl_id,
        LockToken=lock,
        DefaultAction={"Block": {}},
        Rules=_rules({"Disable": {}}),
        VisibilityConfig=_visibility(acl_name),
    )
    before, action, lock = _current(waf, acl_name, acl_id)
    assert before == {"Disable": {}}, f"the web ACL read back guardrails {before!r} before the edit"
    assert action == {"Block": {}}, f"the control update read back default action {action!r}"

    def _switch(token: str):
        return editor_waf.update_web_acl(
            Name=acl_name,
            Scope="REGIONAL",
            Id=acl_id,
            LockToken=token,
            DefaultAction={"Allow": {}},
            Rules=_rules({"ProtectRequestOnly": {"RoleArn": target_arn}}),
            VisibilityConfig=_visibility(acl_name),
        )

    code, message = _refused(lambda: _switch(lock))
    assert code == "AccessDeniedException", (
        f"updating to a role the caller may not pass gave {code!r}: {message!r}"
    )
    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{editor}/acl-editor is not authorized "
        f"to perform: iam:PassRole on resource: {target_arn} because no identity-based policy "
        "allows the iam:PassRole action"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    after, action, lock = _current(waf, acl_name, acl_id)
    assert after == {"Disable": {}}, f"the refused update still changed guardrails to {after!r}"
    assert action == {"Block": {}}, f"the refused update still changed default action to {action!r}"

    _put_policy(
        iam,
        editor,
        [
            waf_only,
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": target_arn},
        ],
    )
    _until_admitted(lambda: _switch(lock))
    final, action, _ = _current(waf, acl_name, acl_id)
    assert final == {"ProtectRequestOnly": {"RoleArn": target_arn}}, (
        f"after PassRole was granted the update read back guardrails {final!r}"
    )
    assert action == {"Allow": {}}, f"after PassRole was granted default action read {action!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
