"""tampered-grant-token-denied-not-invalid-on-data-key-ops."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "tampered-grant-token-denied-not-invalid-on-data-key-ops"
GROUP = "grant-tokens"
SERVICES = ["kms"]

_SESSION = "token-holder"
_SECRET = b"sealed by the key owner"
_KEY_ARN = r"arn:aws:kms:{region}:{account}:key/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}"
_GRANT_ID = re.compile(r"[0-9a-f]{64}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{1,8192}")
_CALLER = re.compile(r"arn:aws:sts::\d{12}:assumed-role/[\w+=,.@-]+/[\w+=,.@-]+")
_ANY_KEY = re.compile(r"arn:aws:kms:[a-z0-9-]+:\d{12}:key/[0-9a-f-]{36}")
_GATED = [
    "Encrypt",
    "GenerateDataKey",
    "GenerateDataKeyWithoutPlaintext",
    "GenerateDataKeyPair",
    "GenerateDataKeyPairWithoutPlaintext",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of the refusal; a call that succeeds raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(got)!r}")


def _calls(kms, key_arn: str, tokens: list[str]) -> dict:
    """One call per gated operation on ``key_arn``, each passing ``tokens``."""
    return {
        "Encrypt": lambda: kms.encrypt(KeyId=key_arn, Plaintext=b"probe", GrantTokens=tokens),
        "GenerateDataKey": lambda: kms.generate_data_key(
            KeyId=key_arn, KeySpec="AES_256", GrantTokens=tokens),
        "GenerateDataKeyWithoutPlaintext": lambda: kms.generate_data_key_without_plaintext(
            KeyId=key_arn, KeySpec="AES_256", GrantTokens=tokens),
        "GenerateDataKeyPair": lambda: kms.generate_data_key_pair(
            KeyId=key_arn, KeyPairSpec="ECC_NIST_P256", GrantTokens=tokens),
        "GenerateDataKeyPairWithoutPlaintext": lambda: kms.generate_data_key_pair_without_plaintext(
            KeyId=key_arn, KeyPairSpec="ECC_NIST_P256", GrantTokens=tokens),
    }


def _grant(kms, key_arn: str, grantee: str, operations: list[str]) -> dict:
    """CreateGrant, retried while IAM has not yet made the new role known to KMS."""
    pause = 1.0
    for attempt in range(10):
        try:
            return kms.create_grant(KeyId=key_arn, GranteePrincipal=grantee, Operations=operations)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArnException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    raise AssertionError("CreateGrant neither returned nor raised")


def _as_role(ctx, role_arn: str):
    """A KMS client for a session of ``role_arn``, retrying AssumeRole while the trust propagates."""
    sts = ctx.client("sts")
    pause = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    return ctx.client("kms", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _masked(message: str) -> str:
    """The refusal message with the caller and key ARNs, which differ per run, masked."""
    message = _CALLER.sub("<caller>", message)
    return _ANY_KEY.sub("<key>", message)


def _altered(token: str) -> str:
    """The token with its middle character replaced: still token-shaped, no longer as issued."""
    mid = len(token) // 2
    swap = "Q" if token[mid] != "Q" else "R"
    return token[:mid] + swap + token[mid + 1:]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A grant token whose grant covers none of Encrypt or data key generation, as issued, altered
    or truncated, gets AccessDeniedException there, never InvalidGrantToken; a covering grant's
    token then authorizes them.
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-tamper-")

    key_arn = kms.create_key(
        Description=name, Tags=[{"TagKey": "sim2real", "TagValue": name}]
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
        "NotFoundException",
    ))
    assert re.fullmatch(_KEY_ARN.format(region=re.escape(ctx.region), account=ctx.account), key_arn), (
        f"CreateKey returned an ARN of {len(key_arn)} chars that is not a key ARN here"
    )

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{name}", (
        f"CreateRole returned an ARN of {len(role_arn)} chars, not the new role's"
    )

    # A Decrypt-only grant: its token is genuine, but covers none of the gated operations.
    narrow = _grant(kms, key_arn, role_arn, ["Decrypt"])
    ctx.on_cleanup(_teardown(
        lambda g=narrow["GrantId"]: kms.revoke_grant(KeyId=key_arn, GrantId=g), "NotFoundException"
    ))
    assert _GRANT_ID.fullmatch(narrow["GrantId"]), (
        f"GrantId of {len(narrow['GrantId'])} chars is not 64 lowercase hex digits"
    )
    token = narrow["GrantToken"]
    assert _TOKEN.fullmatch(token), f"GrantToken of {len(token)} chars is not base64url text"

    holder = _as_role(ctx, role_arn)
    sealed = kms.encrypt(KeyId=key_arn, Plaintext=_SECRET)["CiphertextBlob"]

    # The control: the genuine token lets the role use what its grant allows.
    opened = holder.decrypt(CiphertextBlob=sealed, GrantTokens=[token])
    assert opened["Plaintext"] == _SECRET, "Decrypt under the grant token returned other bytes"
    assert opened["KeyId"] == key_arn, "Decrypt reported a different key than the one sealing"

    # The same refusal whether the token is as issued, altered or truncated: the token's form
    # never turns the denial into a token error.
    forms = (("as-issued", [token]), ("altered", [_altered(token)]), ("truncated", [token[:-16]]))
    for label, tokens in forms:
        for op, call in _calls(holder, key_arn, tokens).items():
            status, code, message = _refused(call)
            got = (status, code, _masked(message))
            want = (
                400,
                "AccessDeniedException",
                f"User: <caller> is not authorized to perform: kms:{op} on resource: <key> "
                f"because no identity-based policy allows the kms:{op} action",
            )
            assert got == want, (
                f"{op} with an {label} grant token answered {got!r}, not {want!r}"
            )

    # Restore: a grant for the gated operations; its own token authorizes them at once.
    wide = _grant(kms, key_arn, role_arn, list(_GATED))
    ctx.on_cleanup(_teardown(
        lambda g=wide["GrantId"]: kms.revoke_grant(KeyId=key_arn, GrantId=g), "NotFoundException"
    ))
    assert _GRANT_ID.fullmatch(wide["GrantId"]), (
        f"GrantId of {len(wide['GrantId'])} chars is not 64 lowercase hex digits"
    )
    wide_token = wide["GrantToken"]
    assert _TOKEN.fullmatch(wide_token), f"GrantToken of {len(wide_token)} chars is not base64url"
    made = {op: call() for op, call in _calls(holder, key_arn, [wide_token]).items()}
    for op, out in made.items():
        assert out["KeyId"] == key_arn, f"{op} under the new grant reported another key"
    assert len(made["GenerateDataKey"]["Plaintext"]) == 32, "an AES_256 data key is not 32 bytes"
    assert "Plaintext" not in made["GenerateDataKeyWithoutPlaintext"], (
        "GenerateDataKeyWithoutPlaintext returned a plaintext key"
    )
    assert "PrivateKeyPlaintext" not in made["GenerateDataKeyPairWithoutPlaintext"], (
        "GenerateDataKeyPairWithoutPlaintext returned a plaintext private key"
    )

    # The independent read: the key owner opens what the role sealed under the new grant.
    back = kms.decrypt(CiphertextBlob=made["Encrypt"]["CiphertextBlob"])["Plaintext"]
    assert back == b"probe", f"the role's ciphertext decrypted to {len(back)} other bytes"

    data_key = made["GenerateDataKey"]
    back = kms.decrypt(CiphertextBlob=data_key["CiphertextBlob"])["Plaintext"]
    assert back == data_key["Plaintext"], "GenerateDataKey's ciphertext opens to another data key"
    back = kms.decrypt(
        CiphertextBlob=made["GenerateDataKeyWithoutPlaintext"]["CiphertextBlob"])["Plaintext"]
    assert len(back) == 32, f"the AES_256 data key sealed without plaintext is {len(back)} bytes"

    keypair = made["GenerateDataKeyPair"]
    back = kms.decrypt(CiphertextBlob=keypair["PrivateKeyCiphertextBlob"])["Plaintext"]
    assert back == keypair["PrivateKeyPlaintext"], (
        "GenerateDataKeyPair's sealed private key opens to another private key"
    )
    for op in ("GenerateDataKeyPair", "GenerateDataKeyPairWithoutPlaintext"):
        out = made[op]
        assert out["KeyPairSpec"] == "ECC_NIST_P256", f"{op} answered KeyPairSpec {out['KeyPairSpec']!r}"
        der = kms.decrypt(CiphertextBlob=out["PrivateKeyCiphertextBlob"])["Plaintext"]
        private = serialization.load_der_private_key(der, password=None)
        assert isinstance(private, ec.EllipticCurvePrivateKey), f"{op} sealed a non-EC private key"
        assert private.curve.name == "secp256r1", f"{op} sealed a key on curve {private.curve.name}"
        public = private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        assert public == out["PublicKey"], f"{op} returned a public key that is not its private key's"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
