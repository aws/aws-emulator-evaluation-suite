"""create-key-secure-transport-deny-accepted-unconditional-deny-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-secure-transport-deny-accepted-unconditional-deny-rejected"
GROUP = "key-policy"
SERVICES = ["kms"]

_LOCKOUT_MESSAGE = "The new key policy will not allow you to update the key policy in the future."
_CALLER_ARN = re.compile(r"^arn:(aws[a-z-]*):(iam|sts)::(\d{12}):.+$")
_KEY_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion after the 7-day minimum window."""
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    return result


def _policy(root: str, extra: list[dict]) -> dict:
    statements = [
        {
            "Sid": "RootAdministers",
            "Effect": "Allow",
            "Principal": {"AWS": root},
            "Action": "kms:*",
            "Resource": "*",
        },
        {
            "Sid": "RefusePlaintextTransport",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "kms:*",
            "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        },
    ]
    return {"Version": "2012-10-17", "Statement": statements + extra}


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A key policy denying kms:* to everyone only when aws:SecureTransport is false passes the
    lockout safety check, is stored as sent and leaves TLS calls working, while an unconditional
    Deny of kms:PutKeyPolicy added to it is refused with MalformedPolicyDocumentException.
    """
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    m = _CALLER_ARN.match(caller)
    assert m, f"caller ARN has an unexpected shape: {caller!r}"
    partition, account = m.group(1), m.group(3)
    assert account == ctx.account, "caller ARN names a different account than the check's own"
    root = f"arn:{partition}:iam::{account}:root"
    marker = ctx.unique_name("sim2real-sectransport-")

    accepted = _policy(root, [])
    created = kms.create_key(
        Policy=json.dumps(accepted),
        Description=f"{marker} conditional deny",
        BypassPolicyLockoutSafetyCheck=False,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = created["KeyId"]
    ctx.on_cleanup(_teardown(lambda kid=key_id: _schedule_deletion(kms, kid), "NotFoundException"))
    assert _KEY_ID.match(key_id), f"KeyId has an unexpected shape: {key_id!r}"
    arn_shape = rf"^arn:{partition}:kms:{re.escape(ctx.region)}:{account}:key/{key_id}$"
    assert re.match(arn_shape, created["Arn"]), "key ARN does not name this Region, account and key"
    assert created["KeyState"] == "Enabled", f"new key state is {created['KeyState']!r}"
    assert created["KeyManager"] == "CUSTOMER", f"KeyManager is {created['KeyManager']!r}"

    stored = kms.get_key_policy(KeyId=key_id, PolicyName="default")
    assert stored.get("PolicyName") == "default", f"PolicyName is {stored.get('PolicyName')!r}"
    assert json.loads(stored["Policy"]) == accepted, (
        f"GetKeyPolicy did not return the policy CreateKey was given: {stored['Policy']!r}"
    )
    names = kms.list_key_policies(KeyId=key_id)["PolicyNames"]
    assert names == ["default"], f"ListKeyPolicies returned {names!r}"

    # Every call here travels over TLS, so the conditional Deny must not bite.
    plaintext = marker.encode()
    blob = kms.encrypt(KeyId=key_id, Plaintext=plaintext)["CiphertextBlob"]
    opened = kms.decrypt(CiphertextBlob=blob)
    assert opened["Plaintext"] == plaintext, "Decrypt over TLS did not return the encrypted bytes"
    assert opened["KeyId"] == created["Arn"], "Decrypt named a different key than the one created"

    locked = _policy(
        root,
        [{"Sid": "NobodyRewrites", "Effect": "Deny", "Principal": "*",
          "Action": "kms:PutKeyPolicy", "Resource": "*"}],
    )
    got = _refusal(
        lambda: kms.create_key(
            Policy=json.dumps(locked),
            Description=f"{marker} unconditional deny",
            BypassPolicyLockoutSafetyCheck=False,
            Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        )
    )
    if isinstance(got, dict):
        leaked = got["KeyMetadata"]["KeyId"]
        ctx.on_cleanup(_teardown(lambda kid=leaked: _schedule_deletion(kms, kid), "NotFoundException"))
        raise AssertionError("CreateKey accepted a policy that denies everyone kms:PutKeyPolicy")
    assert got == ("MalformedPolicyDocumentException", _LOCKOUT_MESSAGE), (
        f"an unconditional PutKeyPolicy deny was refused with {got!r}"
    )

    after = json.loads(kms.get_key_policy(KeyId=key_id, PolicyName="default")["Policy"])
    assert after == accepted, f"the accepted key's policy changed after the refusal: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
