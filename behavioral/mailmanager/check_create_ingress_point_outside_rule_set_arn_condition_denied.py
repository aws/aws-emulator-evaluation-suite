"""create-ingress-point-outside-rule-set-arn-condition-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ingress-point-outside-rule-set-arn-condition-denied"
GROUP = "overly-permissive"
SERVICES = ["mailmanager"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_INLINE = "ingress-point-by-rule-set"


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; a code outside ``not_found`` raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return call


def _refused(ctx, client, request: dict) -> tuple:
    """``(code, message)`` CreateIngressPoint was refused with; acceptance is undone and fails."""
    try:
        made = client.create_ingress_point(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    admin = ctx.client("mailmanager")
    ctx.on_cleanup(
        _teardown(
            lambda i=made["IngressPointId"]: admin.delete_ingress_point(IngressPointId=i),
            "ResourceNotFoundException",
        )
    )
    raise AssertionError(f"CreateIngressPoint unexpectedly created {made!r}")


def _once_granted(ctx, client, request: dict) -> tuple:
    """The refusal after a just-written grant takes effect; AccessDenied retried with backoff."""
    got = _refused(ctx, client, request)
    for attempt in range(8):
        if got[0] != "AccessDeniedException":
            break
        time.sleep(min(2.0 * 2**attempt, 16.0))  # a new grant has no readiness signal
        got = _refused(ctx, client, request)
    return got


def _session(sts, role_arn: str, name: str) -> dict:
    """Assumed-role credentials as client kwargs; a fresh trust policy is retried, bounded."""
    for attempt in range(8):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=name)["Credentials"]
            return {
                "aws_access_key_id": c["AccessKeyId"],
                "aws_secret_access_key": c["SecretAccessKey"],
                "aws_session_token": c["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
        time.sleep(min(2.0 * 2**attempt, 16.0))
    raise AssertionError("unreachable")


def _listed_as(mm, name: str) -> list:
    """Every ListIngressPoints row named ``name``."""
    found, token = [], None
    while True:
        page = mm.list_ingress_points(**({"NextToken": token} if token else {}))
        found += [r for r in page.get("IngressPoints", []) if r["IngressPointName"] == name]
        token = page.get("NextToken")
        if not token:
            return found


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A CreateIngressPoint grant conditioned on ses:MailManagerRuleSetArn authorizes the listed
    rule set and denies any other one with AccessDeniedException until that one is listed too.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/eb-ingress.html
    """
    mm = ctx.client("mailmanager")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    def rule_set(label: str) -> tuple:
        rid = mm.create_rule_set(
            RuleSetName=ctx.unique_name(f"sim2real-mmrsk-{label}-"),
            Rules=[{"Actions": [{"Drop": {}}]}],
            Tags=_TAG,
        )["RuleSetId"]
        ctx.on_cleanup(
            _teardown(lambda r=rid: mm.delete_rule_set(RuleSetId=r), "ResourceNotFoundException")
        )
        assert re.fullmatch(r"rs-[a-z0-9]{1,97}", rid), (
            f"RuleSetId of {len(rid)} chars does not have the rs- form"
        )
        arn = mm.get_rule_set(RuleSetId=rid)["RuleSetArn"]
        assert re.fullmatch(
            rf"arn:[^:]+:ses:{re.escape(ctx.region)}:{ctx.account}:mailmanager-rule-set/"
            rf"{re.escape(rid)}",
            arn,
        ), f"rule set ARN has an unexpected form: {arn!r}"
        return rid, arn

    listed_id, listed_arn = rule_set("in")
    unlisted_id, unlisted_arn = rule_set("out")

    # A deleted traffic policy guarantees every create is refused after authorization.
    dead_policy = mm.create_traffic_policy(
        TrafficPolicyName=ctx.unique_name("sim2real-mmrsk-tp-"),
        PolicyStatements=[],
        DefaultAction="DENY",
        Tags=_TAG,
    )["TrafficPolicyId"]
    ctx.on_cleanup(
        _teardown(
            lambda: mm.delete_traffic_policy(TrafficPolicyId=dead_policy),
            "ResourceNotFoundException",
        )
    )
    assert re.fullmatch(r"tp-[a-z0-9]{1,97}", dead_policy), (
        f"TrafficPolicyId of {len(dead_policy)} chars does not have the tp- form"
    )
    mm.delete_traffic_policy(TrafficPolicyId=dead_policy)

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    role = ctx.unique_name("sim2real-mmrsk-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=_TAG,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(
        rf"arn:{re.escape(partition)}:iam::{ctx.account}:role/{re.escape(role)}", role_arn
    ), "the new role's ARN does not name this account and role"

    def allow_rule_sets(arns: list) -> None:
        statements = [
            {
                "Effect": "Allow",
                "Action": "ses:CreateIngressPoint",
                "Resource": "*",
                "Condition": {"StringEquals": {"ses:MailManagerRuleSetArn": arns}},
            },
            {"Effect": "Allow", "Action": "ses:TagResource", "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": "iam:CreateServiceLinkedRole",
                "Resource": f"arn:{partition}:iam::{ctx.account}:role/aws-service-role/"
                "ses.amazonaws.com/AWSServiceRoleForAmazonSES",
                "Condition": {"StringEquals": {"iam:AWSServiceName": "ses.amazonaws.com"}},
            },
        ]
        iam.put_role_policy(
            RoleName=role,
            PolicyName=_INLINE,
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )

    allow_rule_sets([listed_arn])
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_INLINE), "NoSuchEntity")
    )

    creds = _session(sts, role_arn, ctx.unique_name("mmrsk-"))
    limited = ctx.client("mailmanager", creds=creds)
    caller_arn = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]

    name = ctx.unique_name("sim2real-mmrsk-ip-")
    common = {"IngressPointName": name, "Type": "OPEN", "TrafficPolicyId": dead_policy, "Tags": _TAG}
    no_policy = ("ValidationException", f"TrafficPolicy <{dead_policy}> does not exist")

    got = _once_granted(ctx, limited, {**common, "RuleSetId": listed_id})
    assert got == no_policy, f"the listed rule set, as the limited role, was answered {got!r}"

    got = _refused(ctx, mm, {**common, "RuleSetId": unlisted_id})
    assert got == no_policy, f"the unlisted rule set, as the full caller, was answered {got!r}"

    got = _refused(ctx, limited, {**common, "RuleSetId": unlisted_id})
    expected = (
        "AccessDeniedException",
        f"User: {caller_arn} is not authorized to perform: ses:CreateIngressPoint on resource: "
        f"arn:{partition}:ses:{ctx.region}:{ctx.account}:mailmanager-ingress-point/* because no "
        "identity-based policy allows the ses:CreateIngressPoint action",
    )
    assert got == expected, f"the unlisted rule set, as the limited role, was answered {got!r}"

    assert _listed_as(mm, name) == [], "an ingress point with the refused requests' name is listed"

    allow_rule_sets([listed_arn, unlisted_arn])
    got = _once_granted(ctx, limited, {**common, "RuleSetId": unlisted_id})
    assert got == no_policy, f"the rule set once listed, as the limited role, was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
