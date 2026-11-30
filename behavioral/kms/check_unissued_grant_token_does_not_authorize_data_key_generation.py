"""unissued-grant-token-does-not-authorize-data-key-generation."""

from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unissued-grant-token-does-not-authorize-data-key-generation"
GROUP = "grants"
SERVICES = ["kms"]

_SESSION = "data-key-grantee"
_UNISSUED_TOKEN = "AQpAdGhpcy10b2tlbi13YXMtbmV2ZXItaXNzdWVkLWJ5LWFueS1rbXMta2V5"
_KEY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_GRANT_ID = re.compile(r"[0-9a-f]{64}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _assume(sts, role_arn: str) -> dict:
    """Credentials for ``role_arn``, retried while the new role's trust policy propagates."""
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2**attempt, 8))
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A principal with no key-policy or IAM permission is refused GenerateDataKey and
    GenerateDataKeyPair when it presents a grant token the key never issued, and both succeed
    once it presents the token of a grant the key owner just created for it.
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    role_name = ctx.unique_name("sim2real-behav-kms-dkgt-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    key_id = kms.create_key(
        Description=f"sim2real-{role_name}",
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(
        _teardown(
            lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    assert _KEY_ID.fullmatch(key_id), f"CreateKey minted a key id of {len(key_id)} chars, not a UUID"
    key_arn = kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]
    assert key_arn == f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{key_id}", (
        "DescribeKey names an ARN that is not this Region, account and key id"
    )

    creds = _assume(sts, role_arn)
    grantee = ctx.client(
        "kms",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"

    # The key owner's own call with the same unissued token is the positive control.
    owner_key = kms.generate_data_key(
        KeyId=key_id, KeySpec="AES_256", GrantTokens=[_UNISSUED_TOKEN]
    )
    assert len(owner_key["Plaintext"]) == 32, (
        f"owner data key was {len(owner_key['Plaintext'])} bytes, expected 32"
    )

    for op, call in (
        ("GenerateDataKey", lambda t: grantee.generate_data_key(
            KeyId=key_id, KeySpec="AES_256", GrantTokens=t)),
        ("GenerateDataKeyPair", lambda t: grantee.generate_data_key_pair(
            KeyId=key_id, KeyPairSpec="ECC_NIST_P256", GrantTokens=t)),
    ):
        code, message = _refusal(lambda c=call: c([_UNISSUED_TOKEN]))
        expected = (
            f"User: {caller} is not authorized to perform: kms:{op} on resource: {key_arn} "
            f"because no identity-based policy allows the kms:{op} action"
        )
        assert (code, message) == ("AccessDeniedException", expected), (
            f"{op} with an unissued grant token: got {(code, message)!r}"
        )

    grants = kms.list_grants(KeyId=key_id)["Grants"]
    assert grants == [], f"the key holds {len(grants)} grant(s) before any was created"

    grant = kms.create_grant(
        KeyId=key_id,
        GranteePrincipal=role_arn,
        Operations=["GenerateDataKey", "GenerateDataKeyPair", "Decrypt"],
    )
    grant_id, token = grant["GrantId"], grant["GrantToken"]
    ctx.on_cleanup(
        _teardown(lambda: kms.revoke_grant(KeyId=key_id, GrantId=grant_id), "NotFoundException")
    )
    assert _GRANT_ID.fullmatch(grant_id), f"CreateGrant minted a {len(grant_id)}-char grant id"
    assert token, "CreateGrant returned no grant token"

    data_key = grantee.generate_data_key(KeyId=key_id, KeySpec="AES_256", GrantTokens=[token])
    assert data_key["KeyId"] == key_arn, f"data key names key {data_key['KeyId']!r}"
    opened = kms.decrypt(CiphertextBlob=data_key["CiphertextBlob"])
    assert opened["Plaintext"] == data_key["Plaintext"], (
        "the grantee's data key ciphertext decrypted under the owner to a different plaintext"
    )

    pair = grantee.generate_data_key_pair(
        KeyId=key_id, KeyPairSpec="ECC_NIST_P256", GrantTokens=[token]
    )
    private = kms.decrypt(CiphertextBlob=pair["PrivateKeyCiphertextBlob"])["Plaintext"]
    assert private == pair["PrivateKeyPlaintext"], (
        "the grantee's encrypted private key decrypted under the owner to different bytes"
    )
    assert base64.b64encode(pair["PublicKey"]).startswith(b"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQc"), (
        f"public key is not a P-256 SubjectPublicKeyInfo: {base64.b64encode(pair['PublicKey'])[:40]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
