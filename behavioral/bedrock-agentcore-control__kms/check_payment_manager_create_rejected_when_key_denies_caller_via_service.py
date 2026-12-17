"""payment-manager-create-rejected-when-key-denies-caller-via-service."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "payment-manager-create-rejected-when-key-denies-caller-via-service"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

# PaymentManagerId in the service model: the manager name, a hyphen and ten characters
_MANAGER_ID = re.compile(r"^([0-9a-z][-]?){1,100}-[0-9a-z]{10}$")


def _policy(ctx, *, deny_via_service: bool) -> str:
    """Account-admin key policy, optionally refusing key use forwarded through AgentCore."""
    root = f"arn:aws:iam::{ctx.account}:root"
    statements = [{"Sid": "AccountAdmin", "Effect": "Allow", "Principal": {"AWS": root},
                   "Action": "kms:*", "Resource": "*"}]
    if deny_via_service:
        statements.append({
            "Sid": "NoForwardedUse", "Effect": "Deny", "Principal": {"AWS": root},
            "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"], "Resource": "*",
            "Condition": {"StringEquals": {
                "kms:ViaService": f"bedrock-agentcore.{ctx.region}.amazonaws.com"}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _swallow(codes, fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _gone(ac, manager_id: str) -> None:
    """Delete one manager and wait for the not-found read."""
    _swallow(("ResourceNotFoundException",),
             lambda: ac.delete_payment_manager(paymentManagerId=manager_id))
    deadline = time.monotonic() + 50
    while True:
        try:
            ac.get_payment_manager(paymentManagerId=manager_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("deleted payment manager still answers GetPaymentManager")
        time.sleep(2)


def _names(ac) -> set[str]:
    seen: set[str] = set()
    kwargs: dict = {}
    while True:
        page = ac.list_payment_managers(**kwargs)
        seen.update(m["name"] for m in page["paymentManagers"])
        if not page.get("nextToken"):
            return seen
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePaymentManager checks the caller's own key permissions as forwarded by the service:
    a key policy denying that forwarded use refuses the create, and lifting the deny admits it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-encryption.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    ac = ctx.client("bedrock-agentcore-control")

    key = kms.create_key(
        Description="payment manager key denying forwarded use",
        KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Policy=_policy(ctx, deny_via_service=True),
        Tags=[{"TagKey": "check", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(lambda: _swallow(("NotFoundException",), lambda: kms.schedule_key_deletion(
        KeyId=key_arn, PendingWindowInDays=7)))

    role_name = ctx.unique_name()[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "check", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _swallow(("NoSuchEntity",), lambda: iam.delete_role(RoleName=role_name)))
    iam.put_role_policy(RoleName=role_name, PolicyName="field-key", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": key_arn,
             "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"]},
            # the manager's workload identity is created and tagged as this role
            {"Effect": "Allow", "Action": "bedrock-agentcore:*",
             "Resource": f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:*"}]}))
    ctx.on_cleanup(lambda: _swallow(("NoSuchEntity",), lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName="field-key")))

    name = "".join(ch for ch in ctx.unique_name() if ch.isalnum())[:48]
    request = dict(name=name, authorizerType="AWS_IAM", roleArn=role_arn, kmsKeyArn=key_arn,
                   tags={"check": CHECK})

    denied = (
        "AccessDeniedException",
        f"Cannot access or validate KMS key: {key_arn} A policy, such as a key policy, a resource "
        "control policy (RCP) or a service control policy (SCP), explicitly denied access.",
    )
    for attempt in range(8):
        try:
            leaked = ac.create_payment_manager(**request)
        except ClientError as exc:
            code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        else:
            ctx.on_cleanup(lambda mid=leaked["paymentManagerId"]: _gone(ac, mid))
            raise AssertionError("CreatePaymentManager accepted a key whose policy denies forwarded use")
        # a new role is refused with ValidationException until it can be assumed; only that is waited out
        if code != "ValidationException" or attempt == 7:
            break
        time.sleep(min(2 * 2 ** attempt, 20))
    assert (code, message) == denied, f"the forwarded-use deny produced {(code, message)!r}"
    assert name not in _names(ac), "the refused payment manager is listed by ListPaymentManagers"

    kms.put_key_policy(KeyId=key_arn, PolicyName="default", Policy=_policy(ctx, deny_via_service=False))
    created = None
    for attempt in range(8):
        try:
            created = ac.create_payment_manager(**request)
            break
        except ClientError as exc:
            # the lifted deny and the new role settle eventually; only the graded refusal and the
            # role's ValidationException are waited out
            seen = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if (seen != denied and seen[0] != "ValidationException") or attempt == 7:
                raise
            time.sleep(min(2 * 2 ** attempt, 20))
    manager_id = created["paymentManagerId"]
    ctx.on_cleanup(lambda: _gone(ac, manager_id))
    assert _MANAGER_ID.match(manager_id) and manager_id.startswith(f"{name.lower()}-"), (
        f"CreatePaymentManager returned a paymentManagerId of {len(manager_id)} characters that is "
        "not the manager name, a hyphen and ten characters"
    )
    got = ac.get_payment_manager(paymentManagerId=manager_id)
    assert (got["name"], got.get("kmsKeyArn")) == (name, key_arn), (
        f"after the deny is lifted the manager reads {(got['name'], got.get('kmsKeyArn'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
