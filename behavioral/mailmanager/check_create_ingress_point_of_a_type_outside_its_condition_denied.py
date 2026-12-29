"""create-ingress-point-of-a-type-outside-its-condition-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ingress-point-of-a-type-outside-its-condition-denied"
GROUP = "overly-permissive"
SERVICES = ["mailmanager"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_GRANT = "ingress-point-by-type"


def _teardown(undo, *not_found: str):
    """Cleanup for ``undo()``: the listed not-found codes mean done; anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return call


def _answer(ctx, client, request: dict) -> tuple:
    """``(code, message)`` refusing CreateIngressPoint; if it is accepted, delete it and fail."""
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
    raise AssertionError(f"CreateIngressPoint accepted a request meant to be refused: {made!r}")


def _settled(ctx, client, request: dict) -> tuple:
    """``_answer`` once a fresh role policy applies; AccessDenied retried a bounded number of times."""
    got = _answer(ctx, client, request)
    for attempt in range(8):
        if got[0] != "AccessDeniedException":
            break
        time.sleep(min(2.0 * 2**attempt, 16.0))  # role policy changes publish no ready state
        got = _answer(ctx, client, request)
    return got


def _role_creds(sts, role_arn: str, session: str) -> dict:
    """Credentials for ``role_arn`` shaped as client overrides; trust propagation is retried."""
    for attempt in range(8):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {
                "aws_access_key_id": got["AccessKeyId"],
                "aws_secret_access_key": got["SecretAccessKey"],
                "aws_session_token": got["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
        time.sleep(min(2.0 * 2**attempt, 16.0))
    raise AssertionError("unreachable")


def _with_name(mm, name: str) -> list:
    """Ingress point ids whose name is ``name``, read across all pages."""
    ids, token = [], None
    while True:
        page = mm.list_ingress_points(**({"NextToken": token} if token else {}))
        ids += [r["IngressPointId"] for r in page.get("IngressPoints", [])
                if r["IngressPointName"] == name]
        token = page.get("NextToken")
        if not token:
            return ids


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """With CreateIngressPoint allowed only for ses:MailManagerIngressPointType OPEN, an AUTH
    request is denied with AccessDeniedException while OPEN is authorized, until AUTH is allowed.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/eb-ingress.html
    """
    mm = ctx.client("mailmanager")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    policy_id = mm.create_traffic_policy(
        TrafficPolicyName=ctx.unique_name("sim2real-mmtyk-tp-"),
        PolicyStatements=[],
        DefaultAction="DENY",
        Tags=_TAG,
    )["TrafficPolicyId"]
    ctx.on_cleanup(
        _teardown(
            lambda: mm.delete_traffic_policy(TrafficPolicyId=policy_id),
            "ResourceNotFoundException",
        )
    )
    assert re.fullmatch(r"tp-[a-z0-9]{1,97}", policy_id), (
        f"TrafficPolicyId of {len(policy_id)} chars is not in the tp- form"
    )

    # Deleted before use, so every create below is refused once it is authorized.
    retired = mm.create_rule_set(
        RuleSetName=ctx.unique_name("sim2real-mmtyk-rs-"),
        Rules=[{"Actions": [{"Drop": {}}]}],
        Tags=_TAG,
    )["RuleSetId"]
    ctx.on_cleanup(
        _teardown(lambda: mm.delete_rule_set(RuleSetId=retired), "ResourceNotFoundException")
    )
    assert re.fullmatch(r"rs-[a-z0-9]{1,97}", retired), (
        f"RuleSetId of {len(retired)} chars is not in the rs- form"
    )
    mm.delete_rule_set(RuleSetId=retired)

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    role = ctx.unique_name("sim2real-mmtyk-role-")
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
    ), "CreateRole answered a role ARN that does not name the role it created"

    def allow_types(kinds: list) -> None:
        doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "ses:CreateIngressPoint",
                    "Resource": "*",
                    "Condition": {"StringEquals": {"ses:MailManagerIngressPointType": kinds}},
                },
                {"Effect": "Allow", "Action": "ses:TagResource", "Resource": "*"},
                {
                    "Effect": "Allow",
                    "Action": "iam:CreateServiceLinkedRole",
                    "Resource": f"arn:{partition}:iam::{ctx.account}:role/aws-service-role/"
                    "ses.amazonaws.com/AWSServiceRoleForAmazonSES",
                    "Condition": {"StringEquals": {"iam:AWSServiceName": "ses.amazonaws.com"}},
                },
            ],
        }
        iam.put_role_policy(RoleName=role, PolicyName=_GRANT, PolicyDocument=json.dumps(doc))

    allow_types(["OPEN"])
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_GRANT), "NoSuchEntity")
    )

    creds = _role_creds(sts, role_arn, ctx.unique_name("mmtyk-"))
    narrow = ctx.client("mailmanager", creds=creds)
    narrow_arn = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]

    name = ctx.unique_name("sim2real-mmtyk-ip-")
    shared = {"IngressPointName": name, "RuleSetId": retired, "TrafficPolicyId": policy_id,
              "Tags": _TAG}
    smtp_secret = ctx.unique_name("Pw").replace("-", "")
    auth = {**shared, "Type": "AUTH", "IngressPointConfiguration": {"SmtpPassword": smtp_secret}}
    retired_refusal = ("ValidationException", "RuleSet does not exist")

    got = _settled(ctx, narrow, {**shared, "Type": "OPEN"})
    assert got == retired_refusal, f"an OPEN request under the OPEN-only grant got {got!r}"

    got = _answer(ctx, mm, auth)
    assert got == retired_refusal, f"the AUTH request from the unrestricted caller got {got!r}"

    got = _answer(ctx, narrow, auth)
    assert got == (
        "AccessDeniedException",
        f"User: {narrow_arn} is not authorized to perform: ses:CreateIngressPoint on resource: "
        f"arn:{partition}:ses:{ctx.region}:{ctx.account}:mailmanager-ingress-point/* because no "
        "identity-based policy allows the ses:CreateIngressPoint action",
    ), f"an AUTH request under the OPEN-only grant got {got!r}"

    assert _with_name(mm, name) == [], "the refused requests' ingress point name is listed"

    allow_types(["OPEN", "AUTH"])
    got = _settled(ctx, narrow, auth)
    assert got == retired_refusal, f"the AUTH request once AUTH is allowed got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
