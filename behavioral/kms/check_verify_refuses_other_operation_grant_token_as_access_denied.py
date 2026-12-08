"""verify-refuses-other-operation-grant-token-as-access-denied."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-refuses-other-operation-grant-token-as-access-denied"
GROUP = "grants"
SERVICES = ["kms"]

_SESSION = "verifier"
_PAYLOAD = b"shipment 7781 released to carrier"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_GRANT = re.compile(r"[0-9a-f]{64}")
_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{64,8192}")
# The refusal template, with the caller and key ARNs it names masked.
_DENIED_HEAD = "User: arn:"
_DENIED_MIDDLE = " is not authorized to perform: kms:Verify on resource: arn:"
_DENIED_TAIL = " because no identity-based policy allows the kms:Verify action"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, int]:
    """Code, message and HTTP status of the error ``fn`` raises; success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], err.get("Message", ""), status
    raise AssertionError(f"expected a refusal, got a response with keys {sorted(out)!r}")


def _retry(fn, code: str):
    """Call ``fn`` until it stops answering ``code`` (IAM propagation), at most 10 times."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"still {code} after 10 attempts")


def _altered(token: str) -> str:
    """The token with one character in its middle replaced by another of the same alphabet."""
    mid = len(token) // 2
    swap = "Q" if token[mid] != "Q" else "R"
    return token[:mid] + swap + token[mid + 1 :]


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A principal holding only a Sign grant is refused Verify with AccessDeniedException, not
    InvalidGrantTokenException, for that grant's token as issued, altered or cut short; a Verify
    grant's token then lets the same call report the signature valid.
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    meta = kms.create_key(
        Description=ctx.unique_name("sim2real-behav-kms-vgt-"),
        KeyUsage="SIGN_VERIFY",
        KeySpec="ECC_NIST_P256",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(
        _teardown(
            lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    key_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{key_id}"
    assert _UUID.fullmatch(key_id), f"CreateKey returned a key id of {len(key_id)} chars"
    assert meta["Arn"] == key_arn, "CreateKey returned an ARN not built from Region, account, id"

    role_name = ctx.unique_name("sim2real-behav-kms-vgt-")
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
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", (
        f"CreateRole returned an ARN of {len(role_arn)} chars not built from account and name"
    )

    signed = kms.sign(
        KeyId=key_id, Message=_PAYLOAD, MessageType="RAW", SigningAlgorithm="ECDSA_SHA_256"
    )
    signature = signed["Signature"]
    assert signature[:1] == b"\x30", f"Sign returned a signature starting {signature[:1]!r}"
    owner = kms.verify(
        KeyId=key_id, Message=_PAYLOAD, MessageType="RAW",
        SigningAlgorithm="ECDSA_SHA_256", Signature=signature,
    )
    assert (owner["KeyId"], owner["SignatureValid"]) == (key_arn, True), (
        f"the key owner's Verify answered valid={owner['SignatureValid']!r}"
    )

    sign_grant = _retry(
        lambda: kms.create_grant(KeyId=key_id, GranteePrincipal=role_arn, Operations=["Sign"]),
        "InvalidArnException",
    )
    ctx.on_cleanup(
        _teardown(
            lambda g=sign_grant["GrantId"]: kms.revoke_grant(KeyId=key_id, GrantId=g),
            "NotFoundException",
        )
    )
    assert _GRANT.fullmatch(sign_grant["GrantId"]), (
        f"CreateGrant returned a grant id of {len(sign_grant['GrantId'])} chars"
    )
    sign_token = sign_grant["GrantToken"]
    assert _TOKEN.fullmatch(sign_token), (
        f"CreateGrant returned a grant token of {len(sign_token)} chars outside the base64 shape"
    )

    got = _retry(
        lambda: ctx.client("sts").assume_role(RoleArn=role_arn, RoleSessionName=_SESSION),
        "AccessDenied",
    )["Credentials"]
    grantee = ctx.client(
        "kms",
        creds={
            "aws_access_key_id": got["AccessKeyId"],
            "aws_secret_access_key": got["SecretAccessKey"],
            "aws_session_token": got["SessionToken"],
        },
    )

    # The Sign grant's token works for the operation it names.
    own_sig = grantee.sign(
        KeyId=key_id, Message=_PAYLOAD, MessageType="RAW",
        SigningAlgorithm="ECDSA_SHA_256", GrantTokens=[sign_token],
    )["Signature"]
    checked = kms.verify(
        KeyId=key_id, Message=_PAYLOAD, MessageType="RAW",
        SigningAlgorithm="ECDSA_SHA_256", Signature=own_sig,
    )
    assert checked["SignatureValid"] is True, (
        f"the grantee's signature verified as {checked['SignatureValid']!r}"
    )

    def grantee_verify(tokens):
        return lambda: grantee.verify(
            KeyId=key_id, Message=_PAYLOAD, MessageType="RAW",
            SigningAlgorithm="ECDSA_SHA_256", Signature=signature, GrantTokens=tokens,
        )

    for label, token in (
        ("as issued", sign_token),
        ("altered", _altered(sign_token)),
        ("cut short", sign_token[: len(sign_token) // 2]),
    ):
        code, message, status = _refusal(grantee_verify([token]))
        assert (code, status) == ("AccessDeniedException", 400), (
            f"Verify with the Sign grant's token {label} answered {code} {status}"
        )
        assert (
            message.startswith(_DENIED_HEAD)
            and _DENIED_MIDDLE in message
            and message.endswith(_DENIED_TAIL)
        ), f"Verify with the Sign grant's token {label} answered a message off the template"

    verify_grant = kms.create_grant(
        KeyId=key_id, GranteePrincipal=role_arn, Operations=["Verify"]
    )
    ctx.on_cleanup(
        _teardown(
            lambda g=verify_grant["GrantId"]: kms.revoke_grant(KeyId=key_id, GrantId=g),
            "NotFoundException",
        )
    )
    assert _GRANT.fullmatch(verify_grant["GrantId"]), (
        f"CreateGrant returned a grant id of {len(verify_grant['GrantId'])} chars"
    )
    assert verify_grant["GrantId"] != sign_grant["GrantId"], "two grants share one grant id"
    verify_token = verify_grant["GrantToken"]
    assert _TOKEN.fullmatch(verify_token), (
        f"CreateGrant returned a grant token of {len(verify_token)} chars outside the base64 shape"
    )
    assert verify_token != sign_token, "two grants share one grant token"

    for label, tokens in (
        ("the Verify grant's token", [verify_token]),
        ("an altered token beside the Verify grant's", [_altered(sign_token), verify_token]),
    ):
        ok = grantee_verify(tokens)()
        assert (ok["KeyId"], ok["SignatureValid"], ok["SigningAlgorithm"]) == (
            key_arn, True, "ECDSA_SHA_256",
        ), f"Verify with {label} answered valid={ok['SignatureValid']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
