"""update-payment-manager-second-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-payment-manager-second-key-rejected"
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


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success fails the check with its response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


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


def _execution_role(ctx, iam) -> str:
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
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
            "Resource": f"arn:aws:kms:{ctx.region}:{ctx.account}:key/*",
        }, {
            "Effect": "Allow",
            "Action": "bedrock-agentcore:*",
            "Resource": f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="key-use", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone_or_raise(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="key-use"), "NoSuchEntity"))
    return arn


def _account_key(ctx, kms, **spec) -> dict:
    """A key the account administers through IAM; the role's own policy grants it key use."""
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A payment manager keeps the customer key it was given: an update naming another key is
    refused, the original key stays in use, and naming the same key again is accepted.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-encryption.html
    """
    acc = ctx.client("bedrock-agentcore-control")
    kms = ctx.client("kms")
    role_arn = _execution_role(ctx, ctx.client("iam"))
    first = _account_key(ctx, kms, KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT")
    other = _account_key(ctx, kms, KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT")

    name = _alnum_name(ctx, "sim2realpmfixed")
    created = _create_when_role_usable(
        acc, name=name, authorizerType="AWS_IAM", roleArn=role_arn,
        kmsKeyArn=first["Arn"], tags={"sim2real": CHECK},
    )
    manager_id = created["paymentManagerId"]
    ctx.on_cleanup(lambda: _remove_manager(acc, manager_id))
    _wait_for(lambda: acc.get_payment_manager(paymentManagerId=manager_id),
              lambda r: r["status"] == "READY", "READY after create")

    code, message = _refusal(lambda: acc.update_payment_manager(
        paymentManagerId=manager_id, kmsKeyArn=other["Arn"]))
    assert code == "ValidationException", f"switching keys gave {code!r}: {message!r}"
    expected = (
        "Changing kmsKeyArn is not supported. Once a KMS key is configured on a payment manager, "
        "it cannot be changed. To use a different key, delete and recreate the payment manager."
    )
    assert message == expected, f"switching keys gave message {message!r}"

    held = acc.get_payment_manager(paymentManagerId=manager_id)
    assert held["kmsKeyArn"] == first["Arn"], (
        f"after the refused switch the manager reports kmsKeyArn={held.get('kmsKeyArn')!r}"
    )
    assert held["status"] == "READY", f"the refused switch left status {held['status']!r}"

    acc.update_payment_manager(paymentManagerId=manager_id, kmsKeyArn=first["Arn"],
                               description="same key named again")
    again = _wait_for(lambda: acc.get_payment_manager(paymentManagerId=manager_id),
                      lambda r: r["status"] == "READY"
                      and r.get("description") == "same key named again",
                      "the update that names the same key")
    assert again["kmsKeyArn"] == first["Arn"], f"kmsKeyArn became {again.get('kmsKeyArn')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
