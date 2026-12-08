"""ml-kem-unusable-grant-token-denied-to-caller-without-key-access."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-kem-unusable-grant-token-denied-to-caller-without-key-access"
GROUP = "grants"
SERVICES = ["kms"]

_UNISSUED = base64.b64encode(b"text that names no grant on any key").decode()
_KEY_ARN = re.compile(r"arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_ROLE_ARN = re.compile(r"arn:aws[a-z-]*:iam::\d{12}:role/sim2real-behav-kemrole-[0-9a-z-]+")
_GRANT_ID = re.compile(r"[0-9a-f]{64}")
_SECRET_LEN = 32
_CIPHERTEXT_LEN = 1088


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered keys {sorted(got)!r}")


def _as_role(ctx, role_arn: str):
    """(kms client, assumed-role ARN) for a session of ``role_arn``, retried while IAM propagates."""
    sts = ctx.client("sts")
    pause = 1.0
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="kem-caller")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    cred = got["Credentials"]
    client = ctx.client("kms", creds={
        "aws_access_key_id": cred["AccessKeyId"],
        "aws_secret_access_key": cred["SecretAccessKey"],
        "aws_session_token": cred["SessionToken"],
    })
    return client, got["AssumedRoleUser"]["Arn"]


def _denial(caller: str, action: str, key_arn: str) -> str:
    return (
        f"User: {caller} is not authorized to perform: kms:{action} on resource: {key_arn} "
        f"because no identity-based policy allows the kms:{action} action"
    )


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A caller with no access to an ML-KEM key is denied Encapsulate and Decapsulate, not refused
    over the token, when its GrantTokens entry was never issued; the token of a grant to that
    caller works at once, and the key owner is not refused over the same unissued token.
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-kemrole-")

    key = kms.create_key(
        Description=name, KeySpec="ML_KEM_768", KeyUsage="ENCAPSULATE_DECAPSULATE",
        Tags=[{"TagKey": "sim2real", "TagValue": name}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7),
        "NotFoundException"))
    assert _KEY_ARN.fullmatch(key_arn) and key_arn.endswith(key_id), (
        f"CreateKey returned an ARN of {len(key_arn)} chars that is not a key ARN for its KeyId")
    assert (key["KeySpec"], key["KeyUsage"]) == ("ML_KEM_768", "ENCAPSULATE_DECAPSULATE"), (
        f"CreateKey answered KeySpec {key['KeySpec']!r}, KeyUsage {key['KeyUsage']!r}")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert _ROLE_ARN.fullmatch(role_arn), f"CreateRole returned an ARN of {len(role_arn)} chars"

    sealed = kms.encapsulate(KeyId=key_id, EncapsulationAlgorithm="ML_KEM",
                             GrantTokens=[_UNISSUED])
    assert sealed["KeyId"] == key_arn, "the owner's Encapsulate named another key"
    assert len(sealed["SharedSecret"]) == _SECRET_LEN, (
        f"the shared secret is {len(sealed['SharedSecret'])} bytes, not {_SECRET_LEN}")
    assert len(sealed["SharedSecretCiphertextBlob"]) == _CIPHERTEXT_LEN, (
        f"the ML_KEM_768 ciphertext is {len(sealed['SharedSecretCiphertextBlob'])} bytes")
    blob = sealed["SharedSecretCiphertextBlob"]
    opened = kms.decapsulate(KeyId=key_id, SharedSecretCiphertextBlob=blob,
                             EncapsulationAlgorithm="ML_KEM", GrantTokens=[_UNISSUED])
    assert opened["SharedSecret"] == sealed["SharedSecret"], (
        "the owner's Decapsulate recovered a different shared secret")

    caller_kms, caller = _as_role(ctx, role_arn)
    for action, call in (
        ("Encapsulate", lambda: caller_kms.encapsulate(
            KeyId=key_arn, EncapsulationAlgorithm="ML_KEM", GrantTokens=[_UNISSUED])),
        ("Decapsulate", lambda: caller_kms.decapsulate(
            KeyId=key_arn, SharedSecretCiphertextBlob=blob, EncapsulationAlgorithm="ML_KEM",
            GrantTokens=[_UNISSUED])),
    ):
        code, message = _refused(call)
        assert code == "AccessDeniedException", f"{action} with an unissued token gave {code!r}"
        assert message == _denial(caller, action, key_arn), (
            f"{action} denial message ({len(message)} chars) differs from the expected template")

    grant = kms.create_grant(KeyId=key_id, GranteePrincipal=role_arn,
                             Operations=["Encapsulate", "Decapsulate"])
    grant_id, token = grant["GrantId"], grant["GrantToken"]
    ctx.on_cleanup(_teardown(lambda: kms.revoke_grant(KeyId=key_id, GrantId=grant_id),
                             "NotFoundException"))
    assert _GRANT_ID.fullmatch(grant_id), f"CreateGrant returned a {len(grant_id)}-char GrantId"
    assert 1 <= len(token) <= 8192, f"CreateGrant returned a {len(token)}-char GrantToken"

    granted = caller_kms.encapsulate(KeyId=key_arn, EncapsulationAlgorithm="ML_KEM",
                                     GrantTokens=[token])
    assert granted["KeyId"] == key_arn, "the grantee's Encapsulate named another key"
    shared = caller_kms.decapsulate(
        KeyId=key_arn, SharedSecretCiphertextBlob=granted["SharedSecretCiphertextBlob"],
        EncapsulationAlgorithm="ML_KEM", GrantTokens=[token])
    assert shared["SharedSecret"] == granted["SharedSecret"], (
        "the grantee's Decapsulate recovered a different shared secret")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
