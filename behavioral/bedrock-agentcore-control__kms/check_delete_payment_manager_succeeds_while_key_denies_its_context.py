"""delete-payment-manager-succeeds-while-key-denies-its-context."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-payment-manager-succeeds-while-key-denies-its-context"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

# the encryption context key the service binds to every envelope operation of a manager
_CONTEXT_KEY = "aws:payments-manager:arn"
# what a manager accepted for deletion reports until it is removed
_STILL_VISIBLE = {"READY", "DELETING"}
# the model's PaymentManagerId pattern
_MANAGER_ID = re.compile(r"^([0-9a-z][-]?){1,100}-[0-9a-z]{10}$")
# the not-found refusal with the manager id it names replaced by this marker
_NOT_FOUND = "Payment manager not found: <manager-id>"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_policy(ctx, denied_manager: str | None) -> str:
    """Account-delegated key policy; with a manager ARN, every principal of the account is
    denied the envelope operations bound to that manager's encryption context."""
    root = f"arn:aws:iam::{ctx.account}:root"
    statements = [{"Sid": "Account", "Effect": "Allow", "Principal": {"AWS": root},
                   "Action": "kms:*", "Resource": "*"}]
    if denied_manager:
        statements.append({
            "Sid": "RevokeManager", "Effect": "Deny", "Principal": {"AWS": root},
            "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
            "Condition": {"StringEquals": {f"kms:EncryptionContext:{_CONTEXT_KEY}": denied_manager}}})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _decrypt_outcome(kms, blob: bytes, context: dict) -> str:
    try:
        kms.decrypt(CiphertextBlob=blob, EncryptionContext=context)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "decrypted"


def _until(read, want: str, budget_s: float, what: str) -> None:
    """Poll ``read()`` until it returns ``want``; key policy changes apply eventually."""
    deadline = time.monotonic() + budget_s
    got = read()
    while got != want:
        assert time.monotonic() < deadline, f"{what}: still {got!r} after {budget_s:.0f} s"
        time.sleep(2)
        got = read()


def _get_outcome(ac, manager_id: str):
    try:
        return ac.get_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _not_found(refusal: tuple[str, str], manager_id: str) -> bool:
    """True for the not-found refusal naming this manager."""
    code, message = refusal
    return (code, message.replace(manager_id, "<manager-id>")) == ("ResourceNotFoundException",
                                                                  _NOT_FOUND)


def _gone(ac, manager_id: str, budget_s: float = 120.0) -> tuple[str, str]:
    """Read the manager until it is refused; returns that refusal's code and message."""
    deadline = time.monotonic() + budget_s
    got = _get_outcome(ac, manager_id)
    while isinstance(got, dict):
        # a read just after the delete may still see the manager before it is removed
        assert got["status"] in _STILL_VISIBLE, (
            f"deleted manager reads status {got['status']!r}")
        assert time.monotonic() < deadline, f"payment manager still reads {got['status']!r}"
        time.sleep(2)
        got = _get_outcome(ac, manager_id)
    return got


def _drop(ac, manager_id: str) -> None:
    """Delete the manager and wait until it no longer reads, so the key outlives it."""
    try:
        ac.delete_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    refusal = _gone(ac, manager_id)
    if not _not_found(refusal, manager_id):
        raise AssertionError(f"payment manager read after delete answered {refusal[0]!r}")


def _listed_ids(ac) -> set[str]:
    ids: set[str] = set()
    kwargs: dict = {}
    while True:
        page = ac.list_payment_managers(**kwargs)
        ids.update(row["paymentManagerId"] for row in page["paymentManagers"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeletePaymentManager succeeds while the manager's customer key policy denies the account's
    principals Decrypt under that manager's encryption context, and the manager is then gone.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-encryption.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    ac = ctx.client("bedrock-agentcore-control")

    key_arn = kms.create_key(
        Description="sim2real customer key for a payment manager",
        KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT", Policy=_key_policy(ctx, None),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
        "NotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-pmexec")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="manager-keys", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": key_arn,
             "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]},
            # the service creates the manager's workload identity under this role
            {"Effect": "Allow", "Action": "bedrock-agentcore:*",
             "Resource": f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="manager-keys"), "NoSuchEntity"))

    name = "".join(c for c in ctx.unique_name("sim2realpm") if c.isalnum())[:48]
    description = "pays for the nightly data refresh"
    created = None
    for attempt in range(8):
        try:
            created = ac.create_payment_manager(
                name=name, description=description, authorizerType="AWS_IAM",
                roleArn=role_arn, kmsKeyArn=key_arn, tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # the new role's permissions become usable eventually; only that refusal is retried
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    manager_id = created["paymentManagerId"]
    manager_arn = created["paymentManagerArn"]
    ctx.on_cleanup(lambda mid=manager_id: _drop(ac, mid))
    assert _MANAGER_ID.match(manager_id), (
        f"paymentManagerId has an unexpected shape ({len(manager_id)} chars)")
    arn_shape = (rf"^arn:aws[a-z-]*:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}"
                 rf":payment-manager/{re.escape(manager_id)}$")
    assert re.match(arn_shape, manager_arn), (
        "paymentManagerArn does not name this Region, account and manager id")

    deadline = time.monotonic() + 240
    ready = ac.get_payment_manager(paymentManagerId=manager_id)
    while ready["status"] != "READY":
        assert ready["status"] == "CREATING", f"payment manager settled in {ready['status']!r}"
        assert time.monotonic() < deadline, "payment manager never reached READY"
        time.sleep(2)
        ready = ac.get_payment_manager(paymentManagerId=manager_id)
    assert (ready["name"], ready.get("description"), ready.get("kmsKeyArn")) == (
        name, description, key_arn), (
        f"READY manager reads {(ready['name'], ready.get('description'), ready.get('kmsKeyArn'))!r}")

    # a probe ciphertext under the manager's own context shows when the key refuses it
    context = {_CONTEXT_KEY: manager_arn}
    probe = kms.encrypt(KeyId=key_arn, Plaintext=b"probe",
                        EncryptionContext=context)["CiphertextBlob"]
    assert _decrypt_outcome(kms, probe, context) == "decrypted", "probe did not decrypt before the deny"

    kms.put_key_policy(KeyId=key_arn, PolicyName="default", Policy=_key_policy(ctx, manager_arn))
    _until(lambda: _decrypt_outcome(kms, probe, context), "AccessDeniedException", 120,
           "decrypt under the manager's context after the deny")

    answer = ac.delete_payment_manager(paymentManagerId=manager_id)
    assert answer.get("paymentManagerId") == manager_id, (
        "DeletePaymentManager answered for a different manager id")
    assert answer["status"] in _STILL_VISIBLE, (
        f"DeletePaymentManager answered status {answer['status']!r}")

    # the delete was accepted under the deny; lifting it keeps later reads from decrypting in vain
    kms.put_key_policy(KeyId=key_arn, PolicyName="default", Policy=_key_policy(ctx, None))
    _until(lambda: _decrypt_outcome(kms, probe, context), "decrypted", 120,
           "decrypt under the manager's context after the deny is lifted")

    code, message = _gone(ac, manager_id)
    shown = (code, message.replace(manager_id, "<manager-id>"))
    assert shown == ("ResourceNotFoundException", _NOT_FOUND), (
        f"read after the delete was refused with {shown!r}")
    deadline = time.monotonic() + 60
    while manager_id in _listed_ids(ac):
        assert time.monotonic() < deadline, "ListPaymentManagers still lists the deleted manager"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
