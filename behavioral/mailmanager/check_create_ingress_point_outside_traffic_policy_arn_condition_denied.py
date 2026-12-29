"""create-ingress-point-outside-traffic-policy-arn-condition-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ingress-point-outside-traffic-policy-arn-condition-denied"
GROUP = "overly-permissive"
SERVICES = ["mailmanager"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_POLICY = "ingress-point-by-traffic-policy"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return call


def _refusal(ctx, mm, request: dict) -> tuple:
    """``(code, message)`` of a refused CreateIngressPoint; an accepted one is deleted and fails."""
    try:
        made = mm.create_ingress_point(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ingress_id = made["IngressPointId"]
    admin = ctx.client("mailmanager")
    ctx.on_cleanup(
        _teardown(
            lambda i=ingress_id: admin.delete_ingress_point(IngressPointId=i),
            "ResourceNotFoundException",
        )
    )
    raise AssertionError(f"CreateIngressPoint was accepted: {made!r}")


def _past_propagation(ctx, mm, request: dict) -> tuple:
    """The refusal once a fresh grant is in effect: AccessDenied is retried, bounded."""
    got = _refusal(ctx, mm, request)
    for attempt in range(8):
        if got[0] != "AccessDeniedException":
            return got
        time.sleep(min(2.0 * 2**attempt, 16.0))  # IAM exposes no condition to poll
        got = _refusal(ctx, mm, request)
    return got


def _assume(sts, role_arn: str, session: str) -> dict:
    """Credentials of ``role_arn``; a new role's trust is retried while it propagates."""
    for attempt in range(8):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
        time.sleep(min(2.0 * 2**attempt, 16.0))
    raise AssertionError("unreachable")


def _named(mm, name: str) -> list:
    """Ingress points named ``name``, across every page."""
    rows, token = [], None
    while True:
        page = mm.list_ingress_points(**({"NextToken": token} if token else {}))
        rows += [p for p in page.get("IngressPoints", []) if p["IngressPointName"] == name]
        token = page.get("NextToken")
        if not token:
            return rows


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A grant on ses:CreateIngressPoint scoped by ses:MailManagerTrafficPolicyArn denies a request
    naming another traffic policy with AccessDeniedException, while the named policy is authorized.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/eb-ingress.html
    """
    mm = ctx.client("mailmanager")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    def new_policy(label: str) -> tuple:
        pid = mm.create_traffic_policy(
            TrafficPolicyName=ctx.unique_name(f"sim2real-mmtpk-{label}-"),
            PolicyStatements=[],
            DefaultAction="DENY",
            Tags=_TAG,
        )["TrafficPolicyId"]
        ctx.on_cleanup(
            _teardown(
                lambda p=pid: mm.delete_traffic_policy(TrafficPolicyId=p),
                "ResourceNotFoundException",
            )
        )
        assert re.fullmatch(r"tp-[a-z0-9]{1,97}", pid), (
            f"TrafficPolicyId of {len(pid)} chars is not a tp- id"
        )
        arn = mm.get_traffic_policy(TrafficPolicyId=pid)["TrafficPolicyArn"]
        assert re.fullmatch(
            rf"arn:[^:]+:ses:{re.escape(ctx.region)}:{ctx.account}:mailmanager-traffic-policy/"
            rf"{re.escape(pid)}",
            arn,
        ), f"traffic policy ARN has an unexpected form: {arn!r}"
        return pid, arn

    granted_id, granted_arn = new_policy("ok")
    other_id, other_arn = new_policy("no")

    # A rule set that no longer exists: every request is refused, whoever is authorized.
    gone = mm.create_rule_set(
        RuleSetName=ctx.unique_name("sim2real-mmtpk-rs-"),
        Rules=[{"Actions": [{"Drop": {}}]}],
        Tags=_TAG,
    )["RuleSetId"]
    ctx.on_cleanup(
        _teardown(lambda r=gone: mm.delete_rule_set(RuleSetId=r), "ResourceNotFoundException")
    )
    assert re.fullmatch(r"rs-[a-z0-9]{1,97}", gone), (
        f"RuleSetId of {len(gone)} chars is not an rs- id"
    )
    mm.delete_rule_set(RuleSetId=gone)

    caller = sts.get_caller_identity()
    partition = caller["Arn"].split(":")[1]
    role_name = ctx.unique_name("sim2real-mmtpk-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(
        rf"arn:{re.escape(partition)}:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn
    ), "the created role's ARN is not the documented form for its name"

    def grant(arns: list) -> None:
        iam.put_role_policy(
            RoleName=role_name,
            PolicyName=_POLICY,
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "ses:CreateIngressPoint",
                            "Resource": "*",
                            "Condition": {
                                "StringEquals": {"ses:MailManagerTrafficPolicyArn": arns}
                            },
                        },
                        {
                            "Effect": "Allow",
                            "Action": "ses:TagResource",
                            "Resource": "*",
                        },
                        {
                            "Effect": "Allow",
                            "Action": "iam:CreateServiceLinkedRole",
                            "Resource": f"arn:{partition}:iam::{ctx.account}:role/aws-service-role/"
                            "ses.amazonaws.com/AWSServiceRoleForAmazonSES",
                            "Condition": {
                                "StringEquals": {"iam:AWSServiceName": "ses.amazonaws.com"}
                            },
                        },
                    ],
                }
            ),
        )

    grant([granted_arn])
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY),
            "NoSuchEntity",
        )
    )

    creds = _assume(sts, role_arn, ctx.unique_name("mmtpk-"))
    scoped_creds = {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }
    scoped = ctx.client("mailmanager", creds=scoped_creds)
    session_arn = ctx.client("sts", creds=scoped_creds).get_caller_identity()["Arn"]

    name = ctx.unique_name("sim2real-mmtpk-ip-")
    base = {"IngressPointName": name, "Type": "OPEN", "RuleSetId": gone, "Tags": _TAG}
    missing_rule_set = ("ValidationException", "RuleSet does not exist")

    # The granted traffic policy passes authorization and reaches the service's own validation.
    got = _past_propagation(ctx, scoped, {**base, "TrafficPolicyId": granted_id})
    assert got == missing_rule_set, f"the granted traffic policy was refused with {got!r}"

    # Twin control: the other traffic policy is itself valid for the unscoped caller.
    got = _refusal(ctx, mm, {**base, "TrafficPolicyId": other_id})
    assert got == missing_rule_set, f"the other traffic policy, unscoped, was refused with {got!r}"

    # The one break: the scoped role names the traffic policy its condition does not list.
    got = _refusal(ctx, scoped, {**base, "TrafficPolicyId": other_id})
    region_arn = f"arn:{partition}:ses:{ctx.region}:{ctx.account}"
    assert got == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: ses:CreateIngressPoint on resource: "
        f"{region_arn}:mailmanager-ingress-point/* because no identity-based policy allows the "
        "ses:CreateIngressPoint action",
    ), f"a traffic policy outside the condition was answered with {got!r}"

    assert _named(mm, name) == [], "an ingress point carrying the refused requests' name exists"

    # Restore: listing the other traffic policy authorizes it too.
    grant([granted_arn, other_arn])
    got = _past_propagation(ctx, scoped, {**base, "TrafficPolicyId": other_id})
    assert got == missing_rule_set, f"the newly granted traffic policy was refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
