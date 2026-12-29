"""update-ingress-point-outside-traffic-policy-arn-condition-denied."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-ingress-point-outside-traffic-policy-arn-condition-denied"
GROUP = "iam-condition"
SERVICES = ["iam", "mailmanager"]

_TAG = "mm-update-condition"
_SESSION = "mm-update-caller"
_POLICY_NAME = "update-to-one-traffic-policy"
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


def _update_policy(allowed_arns: list[str]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "ses:UpdateIngressPoint", "Resource": "*",
         "Condition": {"ArnEquals": {"ses:MailManagerTrafficPolicyArn": allowed_arns}}},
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
    """Under an ses:MailManagerTrafficPolicyArn condition, UpdateIngressPoint naming another traffic
    policy, or none, is denied before the endpoint is looked up; the allowed ARN, and a role listing
    both ARNs, pass authorization and reach the ingress-point existence check.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_mailmanager.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    mm = ctx.client("mailmanager")
    labels = [{"Key": "sim2real", "Value": _TAG}]

    arns = {}
    for label in ("granted", "other"):
        policy_id = mm.create_traffic_policy(
            TrafficPolicyName=ctx.unique_name(f"sim2real-xsvc-mm-up-{label}-"),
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

    narrow, caller = _role_session(ctx, iam, sts, "sim2real-xsvc-mm-up-",
                                   _update_policy([granted_arn]), labels, partition)
    wide, _ = _role_session(ctx, iam, sts, "sim2real-xsvc-mm-upw-",
                            _update_policy([granted_arn, other_arn]), labels, partition)

    # No ingress point by this id exists, so no update can take effect.
    absent_point = f"inp-{uuid.uuid4().hex[:24]}"
    point_arn = f"arn:{partition}:ses:{ctx.region}:{ctx.account}:mailmanager-ingress-point/{absent_point}"

    def update(client, **changes):
        return lambda: client.update_ingress_point(IngressPointId=absent_point, **changes)

    not_found = ("ResourceNotFoundException", f"Resource <{absent_point}> does not exist")
    control = _past_authorization(ctx, update(narrow, TrafficPolicyId=granted_id))
    assert control == not_found, f"the granted traffic policy was answered {control!r}"
    admitted = _past_authorization(ctx, update(wide, TrafficPolicyId=other_id))
    assert admitted == not_found, (
        f"a role listing both ARNs was answered {admitted!r} for the other traffic policy")

    denial = ("AccessDeniedException",
              f"User: {caller} is not authorized to perform: ses:UpdateIngressPoint on resource: "
              f"{point_arn} because no identity-based policy allows the ses:UpdateIngressPoint "
              f"action")
    other = _refusal(update(narrow, TrafficPolicyId=other_id))
    assert other == denial, f"a traffic policy outside the condition was answered {other!r}"
    # Without a TrafficPolicyId the key is absent from the request, so ArnEquals cannot match.
    unnamed = _refusal(update(narrow, TlsPolicy="REQUIRED"))
    assert unnamed == denial, f"an update naming no traffic policy was answered {unnamed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
