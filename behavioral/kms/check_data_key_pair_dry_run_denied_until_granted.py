"""data-key-pair-dry-run-denied-until-granted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-key-pair-dry-run-denied-until-granted"
GROUP = "dry-run"
SERVICES = ["kms"]

_SESSION = "dry-run-caller"
_DRY_RUN_MESSAGE = "The request would have succeeded, but the DryRun option is set."
_PAIR_OPS = ("GenerateDataKeyPair", "GenerateDataKeyPairWithoutPlaintext")
_KEY_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
_TOKEN_TEXT = re.compile(r"[A-Za-z0-9_-]+={0,2}")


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
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _assert_denied(
    code: str, msg: str, caller: str, op: str, key_arn: str, what: str
) -> None:
    """An access denial for ``op``: its code, its stable wording, and the caller and key."""
    assert code == "AccessDeniedException", f"{what} answered {code!r}"
    assert msg.startswith("User: ") and msg.endswith(
        f"because no identity-based policy allows the kms:{op} action"
    ), f"{what} denial said {msg!r}"
    for part in (caller, key_arn, f"is not authorized to perform: kms:{op} on resource:"):
        assert part in msg, f"{what} denial ({len(msg)} chars) omits a {len(part)}-char part"


def _with_backoff(fn, transient_code: str):
    """``fn()``, retried with backoff while a just-created role answers ``transient_code``."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != transient_code or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable: the loop returns or raises")


def _pair(client, op: str, **kw) -> dict:
    method = getattr(client, "generate_data_key_pair" if op == "GenerateDataKeyPair"
                     else "generate_data_key_pair_without_plaintext")
    return method(KeyPairSpec="ECC_NIST_P384", **kw)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """DryRun on the data key pair operations evaluates the caller's access: a caller without it is
    denied, and once a grant allows the operation DryRun answers DryRunOperationException instead.
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    name = ctx.unique_name("sim2real-behav-dkp-dryrun-")
    key_arn = kms.create_key(
        Description=name,
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": name}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    key_shape = rf"arn:aws:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_KEY_UUID}"
    assert re.fullmatch(key_shape, key_arn), (
        f"the new key's ARN ({len(key_arn)} chars) is not a key ARN in this account and Region"
    )

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": name}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=name)["Role"]["Arn"]
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{name}", (
        f"GetRole answered an ARN of {len(role_arn)} chars, not the new role's own ARN"
    )

    issued = _with_backoff(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION), "AccessDenied"
    )["Credentials"]
    as_role = ctx.client(
        "kms",
        creds={
            "aws_access_key_id": issued["AccessKeyId"],
            "aws_secret_access_key": issued["SecretAccessKey"],
            "aws_session_token": issued["SessionToken"],
        },
    )
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{name}/{_SESSION}"

    # Without any access, the real call is denied, and DryRun reports that same denial.
    for op in _PAIR_OPS:
        code, msg = _refusal(lambda op=op: _pair(as_role, op, KeyId=key_arn))
        _assert_denied(code, msg, caller, op, key_arn, f"{op} without access")
        code, msg = _refusal(lambda op=op: _pair(as_role, op, KeyId=key_arn, DryRun=True))
        _assert_denied(code, msg, caller, op, key_arn, f"{op} DryRun without access")

    grant = _with_backoff(
        lambda: kms.create_grant(
            KeyId=key_arn, GranteePrincipal=role_arn, Operations=list(_PAIR_OPS)
        ),
        "InvalidArnException",
    )
    ctx.on_cleanup(
        _teardown(
            lambda: kms.revoke_grant(KeyId=key_arn, GrantId=grant["GrantId"]),
            "NotFoundException",
        )
    )
    assert re.fullmatch(r"[0-9a-f]{64}", grant["GrantId"]), (
        f"the GrantId ({len(grant['GrantId'])} chars) is not 64 lowercase hex digits"
    )
    tokens = [grant["GrantToken"]]
    assert _TOKEN_TEXT.fullmatch(tokens[0]) and len(tokens[0]) <= 8192, (
        f"the grant token ({len(tokens[0])} chars) is not base64url text of 1 to 8192 chars"
    )

    # With the grant, DryRun answers that the request would have succeeded, and returns no pair.
    for op in _PAIR_OPS:
        code, msg = _refusal(
            lambda op=op: _pair(as_role, op, KeyId=key_arn, GrantTokens=tokens, DryRun=True)
        )
        assert (code, msg) == ("DryRunOperationException", _DRY_RUN_MESSAGE), (
            f"{op} DryRun with a grant answered {code!r}: {msg!r}"
        )

    # The identical request without DryRun now returns a pair under the key.
    full = _pair(as_role, "GenerateDataKeyPair", KeyId=key_arn, GrantTokens=tokens)
    assert full["KeyId"] == key_arn, f"the pair came back under {full['KeyId']!r}"
    assert full["KeyPairSpec"] == "ECC_NIST_P384", f"pair spec was {full['KeyPairSpec']!r}"
    opened = kms.decrypt(CiphertextBlob=full["PrivateKeyCiphertextBlob"])
    assert opened["Plaintext"] == full["PrivateKeyPlaintext"], (
        "the encrypted private key did not decrypt to the plaintext private key returned with it"
    )
    sealed = _pair(as_role, "GenerateDataKeyPairWithoutPlaintext", KeyId=key_arn,
                   GrantTokens=tokens)
    assert "PrivateKeyPlaintext" not in sealed, (
        f"the without-plaintext response carried {sorted(sealed)!r}"
    )
    assert kms.decrypt(CiphertextBlob=sealed["PrivateKeyCiphertextBlob"])["KeyId"] == key_arn, (
        "the encrypted private key does not decrypt under the key that generated it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
