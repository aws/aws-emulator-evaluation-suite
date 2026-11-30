"""forged-grant-token-refused-for-caller-without-key-access."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forged-grant-token-refused-for-caller-without-key-access"
GROUP = "grants"
SERVICES = ["kms"]

_FORGED = base64.b64encode(b"a string that no grant ever issued").decode()
_PLAINTEXT = b"payload sealed before the grant exists"
_SESSION = "grant-token-caller"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_GRANT_ID = re.compile(r"[0-9a-f]{64}")
_GRANT_TOKEN = re.compile(r"[A-Za-z0-9_-]+={0,2}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _assert_denied(
    code: str, msg: str, caller: str, action: str, key_arn: str, what: str
) -> None:
    """A denial for a caller no policy or grant lets use the key: code, wording, caller and key."""
    assert code == "AccessDeniedException", f"{what} answered {code!r}: {msg!r}"
    assert msg.startswith("User: ") and msg.endswith(
        f"because no identity-based policy allows the kms:{action} action"
    ), f"{what} refusal said {msg!r}"
    for part in (caller, key_arn, f"is not authorized to perform: kms:{action} on resource:"):
        assert part in msg, f"{what} refusal ({len(msg)} chars) omits a {len(part)}-char part"


def _new_key(ctx, kms, label: str) -> str:
    name = ctx.unique_name(f"sim2real-behav-{label}-")
    arn = kms.create_key(
        Description=name,
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": name}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda a=arn: kms.schedule_key_deletion(KeyId=a, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    shape = rf"arn:aws:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}"
    assert re.fullmatch(shape, arn), (
        f"CreateKey returned an ARN of {len(arn)} chars, not a key ARN in this account and Region"
    )
    return arn


def _grant_once_role_is_known(kms, key_arn: str, role_arn: str) -> dict:
    """CreateGrant to a new role; KMS answers InvalidArnException until IAM has propagated it."""
    delay = 1.0
    for attempt in range(10):
        try:
            return kms.create_grant(
                KeyId=key_arn,
                GranteePrincipal=role_arn,
                Operations=["GenerateDataKeyWithoutPlaintext", "ReEncryptFrom", "ReEncryptTo"],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArnException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable: the loop returns or raises")


def _role_session(ctx, role_arn: str):
    """A KMS client signed as the role; AssumeRole retries while the new role propagates."""
    sts = ctx.client("sts")
    delay = 1.0
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    c = got["Credentials"]
    return ctx.client(
        "kms",
        creds={
            "aws_access_key_id": c["AccessKeyId"],
            "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"],
        },
    )


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A grant token authorizes only through the grant that issued it: a caller with no key access
    is denied with a forged token or another key's genuine one, while the token CreateGrant
    returned works at once on its own key.
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    granted = _new_key(ctx, kms, "granted")
    ungranted = _new_key(ctx, kms, "ungranted")

    role = ctx.unique_name("sim2real-behav-grantee-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": role}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", (
        f"CreateRole returned an ARN of {len(role_arn)} chars, not the role's own ARN"
    )

    sealed_granted = kms.encrypt(KeyId=granted, Plaintext=_PLAINTEXT)["CiphertextBlob"]
    sealed_ungranted = kms.encrypt(KeyId=ungranted, Plaintext=_PLAINTEXT)["CiphertextBlob"]

    grant = _grant_once_role_is_known(kms, granted, role_arn)
    ctx.on_cleanup(
        _teardown(
            lambda g=grant["GrantId"]: kms.revoke_grant(KeyId=granted, GrantId=g),
            "NotFoundException",
        )
    )
    token = grant["GrantToken"]
    assert _GRANT_ID.fullmatch(grant["GrantId"]), (
        f"GrantId of {len(grant['GrantId'])} chars is not 64 lowercase hex digits"
    )
    assert _GRANT_TOKEN.fullmatch(token) and len(token) <= 8192, (
        f"GrantToken of {len(token)} chars is not base64url text of 1 to 8192 chars"
    )
    as_role = _role_session(ctx, role_arn)

    # The control: the token CreateGrant returned authorizes the role immediately.
    made = as_role.generate_data_key_without_plaintext(
        KeyId=granted, KeySpec="AES_256", GrantTokens=[token]
    )
    assert made["KeyId"] == granted, f"data key came back under {made['KeyId']!r}"
    assert "Plaintext" not in made, f"the response carried a plaintext key: {sorted(made)!r}"
    rewrapped = as_role.re_encrypt(
        CiphertextBlob=sealed_granted, DestinationKeyId=granted,
        GrantTokens=[token],
    )
    assert rewrapped["KeyId"] == granted and rewrapped["SourceKeyId"] == granted, (
        f"ReEncrypt reported source {rewrapped['SourceKeyId']!r} and destination "
        f"{rewrapped['KeyId']!r}"
    )
    opened = kms.decrypt(CiphertextBlob=rewrapped["CiphertextBlob"])["Plaintext"]
    assert opened == _PLAINTEXT, f"the re-encrypted blob decrypted to {opened!r}"

    # The refusal: the same role, a key it has no grant on, a token no grant issued.
    code, msg = _refusal(
        lambda: as_role.generate_data_key_without_plaintext(
            KeyId=ungranted, KeySpec="AES_256", GrantTokens=[_FORGED]
        )
    )
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
    _assert_denied(
        code, msg, caller, "GenerateDataKeyWithoutPlaintext", ungranted,
        "GenerateDataKeyWithoutPlaintext with a forged token",
    )
    code, msg = _refusal(
        lambda: as_role.re_encrypt(
            CiphertextBlob=sealed_ungranted, DestinationKeyId=ungranted, GrantTokens=[_FORGED]
        )
    )
    _assert_denied(
        code, msg, caller, "ReEncryptFrom", ungranted,
        "ReEncrypt with a forged token",
    )

    # A genuine token is no better on a key its grant does not cover.
    code, msg = _refusal(
        lambda: as_role.generate_data_key_without_plaintext(
            KeyId=ungranted, KeySpec="AES_256", GrantTokens=[token]
        )
    )
    _assert_denied(
        code, msg, caller, "GenerateDataKeyWithoutPlaintext", ungranted,
        "GenerateDataKeyWithoutPlaintext with another key's grant token",
    )
    code, msg = _refusal(
        lambda: as_role.re_encrypt(
            CiphertextBlob=sealed_ungranted, DestinationKeyId=ungranted, GrantTokens=[token]
        )
    )
    _assert_denied(
        code, msg, caller, "ReEncryptFrom", ungranted,
        "ReEncrypt with another key's grant token",
    )

    # Nothing was granted on the second key, so the refusal left it exactly as it was.
    pages = kms.get_paginator("list_grants").paginate(KeyId=ungranted)
    grants = [g for page in pages for g in page["Grants"]]
    assert grants == [], f"the ungranted key now lists {len(grants)} grant(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
