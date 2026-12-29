"""create-ingress-point-outside-traffic-policy-arn-condition-denied."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ingress-point-outside-traffic-policy-arn-condition-denied"
GROUP = "iam-condition"
SERVICES = ["iam", "mailmanager"]

_TAG = "mm-tp-arn-condition"
_SESSION = "mm-tp-arn-caller"
_POLICY_NAME = "create-with-one-traffic-policy"
# Codes a just-granted permission or a just-issued session answers until it propagates.
_PROPAGATING = ("AccessDeniedException", "UnrecognizedClientException")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _assume(sts, role_arn: str) -> dict:
    """Role credentials; a new role's trust can refuse AssumeRole until IAM propagates it."""
    delay = 1.0
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _past_authorization(ctx, fn) -> tuple[str, str]:
    """The first refusal of ``fn`` past authorization: a fresh grant or session propagates."""
    delay = 1.0
    for _ in range(10):
        got = _refusal(fn)
        left = ctx.time_left()
        if got[0] not in _PROPAGATING or (left is not None and left < 60):
            return got
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    return got


def _named_points(mm, name: str) -> list[str]:
    ids, token = [], None
    while True:
        page = mm.list_ingress_points(**({"NextToken": token} if token else {}))
        ids += [p["IngressPointId"] for p in page.get("IngressPoints", [])
                if p["IngressPointName"] == name]
        token = page.get("NextToken")
        if not token:
            return ids


def _delete_named_points(mm, name: str) -> None:
    """A refused create leaves no ingress point; one a target accepted anyway is removed."""
    for point_id in _named_points(mm, name):
        _teardown(lambda p=point_id: mm.delete_ingress_point(IngressPointId=p),
                  "ResourceNotFoundException")()


def _policy(allowed_arns: list[str], tag_scope: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "ses:CreateIngressPoint", "Resource": "*",
         "Condition": {"ArnEquals": {"ses:MailManagerTrafficPolicyArn": allowed_arns}}},
        {"Effect": "Allow", "Action": "ses:TagResource", "Resource": tag_scope},
    ]})


def _role_session(ctx, iam, sts, prefix: str, policy: str, labels: list, partition: str):
    """A role of this account holding only ``policy``, and a Mail Manager client acting as it."""
    role_name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=labels)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME, PolicyDocument=policy)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName=_POLICY_NAME), "NoSuchEntity"))
    creds = _assume(sts, role_arn)
    session = {"aws_access_key_id": creds["AccessKeyId"],
               "aws_secret_access_key": creds["SecretAccessKey"],
               "aws_session_token": creds["SessionToken"]}
    caller = ctx.client("sts", creds=session).get_caller_identity()["Arn"]
    assert caller == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}", (
        f"the role session's caller ARN reads {caller!r}")
    return ctx.client("mailmanager", creds=session), caller


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy allowing CreateIngressPoint only under one ses:MailManagerTrafficPolicyArn denies
    a request naming another traffic policy with AccessDeniedException; a role listing both
    passes authorization and reaches the rule-set existence check.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_mailmanager.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    mm = ctx.client("mailmanager")
    labels = [{"Key": "sim2real", "Value": _TAG}]

    arns = {}
    for label in ("granted", "other"):
        policy_id = mm.create_traffic_policy(
            TrafficPolicyName=ctx.unique_name(f"sim2real-xsvc-mm-{label}-"),
            PolicyStatements=[], DefaultAction="DENY", Tags=labels)["TrafficPolicyId"]
        ctx.on_cleanup(_teardown(lambda p=policy_id: mm.delete_traffic_policy(TrafficPolicyId=p),
                                 "ResourceNotFoundException"))
        arns[label] = (policy_id, mm.get_traffic_policy(TrafficPolicyId=policy_id)["TrafficPolicyArn"])
    for label, (policy_id, arn) in arns.items():
        pattern = rf"arn:[^:]+:ses:{re.escape(ctx.region)}:{ctx.account}:mailmanager-traffic-policy/{re.escape(policy_id)}"
        assert re.fullmatch(pattern, arn), f"the {label} traffic policy's ARN reads {arn!r}"
    granted_id, granted_arn = arns["granted"]
    other_id, other_arn = arns["other"]
    partition = granted_arn.split(":")[1]
    points = f"arn:{partition}:ses:{ctx.region}:{ctx.account}:mailmanager-ingress-point/*"

    narrow, caller = _role_session(ctx, iam, sts, "sim2real-xsvc-mm-tp-",
                                   _policy([granted_arn], points), labels, partition)
    wide, _ = _role_session(ctx, iam, sts, "sim2real-xsvc-mm-tpw-",
                            _policy([granted_arn, other_arn], points), labels, partition)

    # No rule set by this id exists, so a request past authorization is refused as invalid.
    absent_rule_set = f"rs-{uuid.uuid4().hex[:24]}"
    name = ctx.unique_name("sim2real-xsvc-mm-inp-")
    ctx.on_cleanup(lambda: _delete_named_points(mm, name))

    def create(client, policy_id: str):
        return lambda: client.create_ingress_point(
            IngressPointName=name, Type="OPEN", RuleSetId=absent_rule_set,
            TrafficPolicyId=policy_id, Tags=labels)

    past_auth = ("ValidationException", "RuleSet does not exist")
    control = _past_authorization(ctx, create(narrow, granted_id))
    assert control == past_auth, f"the granted traffic policy was answered {control!r}"
    admitted = _past_authorization(ctx, create(wide, other_id))
    assert admitted == past_auth, (
        f"a role listing both ARNs was answered {admitted!r} for the other traffic policy")

    denied = _refusal(create(narrow, other_id))
    assert denied == ("AccessDeniedException",
                      f"User: {caller} is not authorized to perform: ses:CreateIngressPoint on "
                      f"resource: {points} because no identity-based policy allows the "
                      f"ses:CreateIngressPoint action"), (
        f"a traffic policy outside the condition was answered {denied!r}")
    assert _named_points(mm, name) == [], "an ingress point exists under the refused name"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
