"""create-payment-manager-key-not-granted-to-role-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-payment-manager-key-not-granted-to-role-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_AGENTCORE_PRINCIPAL = "bedrock-agentcore.amazonaws.com"


def _alnum_name(ctx, prefix: str) -> str:
    """A unique payment-manager name: letters and digits only, at most 48 characters."""
    return "".join(ch for ch in ctx.unique_name(prefix) if ch.isalnum())[:48]


def _gone_or_raise(undo, *absent_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float = 180.0):
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {seen!r}")
        time.sleep(2)


def _remove_manager(acc, manager_id: str) -> None:
    """Delete the manager and return only once a read no longer finds it."""
    try:
        acc.delete_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        try:
            acc.get_payment_manager(paymentManagerId=manager_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("payment manager still readable 150s after its delete")


def _grant(ctx, iam, role: str, key_arns: list) -> None:
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
            "Resource": key_arns,
        }, {
            "Effect": "Allow",
            "Action": "bedrock-agentcore:*",
            "Resource": f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:*",
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="key-use", PolicyDocument=json.dumps(access))


def _execution_role(ctx, iam, key_arns: list):
    name = ctx.unique_name("sim2real-xsvc-pmkey")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": _AGENTCORE_PRINCIPAL},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_or_raise(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    _grant(ctx, iam, name, key_arns)
    ctx.on_cleanup(_gone_or_raise(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="key-use"), "NoSuchEntity"))
    return name, arn


def _account_key(ctx, kms, **spec) -> dict:
    """A key the account administers through IAM, so only identity policies grant its use."""
    meta = kms.create_key(
        Description="sim2real payment manager key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        **spec,
    )["KeyMetadata"]
    ctx.on_cleanup(_gone_or_raise(
        lambda kid=meta["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7),
        "NotFoundException"))
    return meta


def _create_when_role_usable(acc, **request):
    """The service checks the new role's access at create; IAM propagation refuses it briefly."""
    for attempt in range(8):
        try:
            return acc.create_payment_manager(**request)
        except ClientError as exc:
            error = exc.response["Error"]
            propagating = error["Code"] == "AccessDeniedException" or (
                error["Code"] == "ValidationException"
                and error.get("Message", "").startswith("The roleArn does not have kms:")
            )
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _create_expecting_refusal(ctx, acc, **request):
    """(code, message) of a refused create; an accepted one is removed and fails the check."""
    try:
        made = acc.create_payment_manager(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(lambda mid=made["paymentManagerId"]: _remove_manager(acc, mid))
    raise AssertionError(f"the create was expected to be refused but succeeded: {made!r}")


def _names(acc) -> set:
    return {s["name"] for page in acc.get_paginator("list_payment_managers").paginate()
            for s in page["paymentManagers"]}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePaymentManager refuses a key the execution role's policy does not grant and creates
    nothing; once the role is granted that key, the identical create succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-encryption.html
    """
    acc = ctx.client("bedrock-agentcore-control")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    granted = _account_key(ctx, kms, KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT")
    withheld = _account_key(ctx, kms, KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT")
    role_name, role_arn = _execution_role(ctx, iam, [granted["Arn"]])

    control_name = _alnum_name(ctx, "sim2realpmgrant")
    control = _create_when_role_usable(
        acc, name=control_name, authorizerType="AWS_IAM", roleArn=role_arn,
        kmsKeyArn=granted["Arn"], tags={"sim2real": CHECK},
    )
    control_id = control["paymentManagerId"]
    ctx.on_cleanup(lambda: _remove_manager(acc, control_id))
    _wait_for(lambda: acc.get_payment_manager(paymentManagerId=control_id),
              lambda r: r["status"] == "READY", "READY for the control manager")

    refused_name = _alnum_name(ctx, "sim2realpmnogrant")
    request = dict(name=refused_name, authorizerType="AWS_IAM", roleArn=role_arn,
                   kmsKeyArn=withheld["Arn"], tags={"sim2real": CHECK})
    code, message = _create_expecting_refusal(ctx, acc, **request)
    assert code == "ValidationException", f"the ungranted key gave {code!r}: {message!r}"
    expected = (
        "The roleArn does not have kms:GenerateDataKey/kms:Decrypt permission on the KMS key. "
        f"Ensure the role's policy grants these actions on {withheld['Arn']}"
    )
    assert message == expected, f"the ungranted key gave message {message!r}"
    # the control's listing is the barrier the absence read waits behind
    listed = _wait_for(lambda: _names(acc), lambda names: control_name in names,
                       "the control manager listed")
    assert refused_name not in listed, "the refused create left a manager listed"

    _grant(ctx, iam, role_name, [granted["Arn"], withheld["Arn"]])
    made = _create_when_role_usable(acc, **request)
    made_id = made["paymentManagerId"]
    ctx.on_cleanup(lambda: _remove_manager(acc, made_id))
    ready = _wait_for(lambda: acc.get_payment_manager(paymentManagerId=made_id),
                      lambda r: r["status"] == "READY", "READY once the key is granted")
    assert ready["kmsKeyArn"] == withheld["Arn"], f"kmsKeyArn={ready.get('kmsKeyArn')!r}"
    _wait_for(lambda: _names(acc), lambda names: refused_name in names,
              "the granted create listed by ListPaymentManagers")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
