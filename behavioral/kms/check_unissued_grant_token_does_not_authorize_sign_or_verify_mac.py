"""unissued-grant-token-does-not-authorize-sign-or-verify-mac."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unissued-grant-token-does-not-authorize-sign-or-verify-mac"
GROUP = "grants"
SERVICES = ["kms"]

_SESSION = "signing-grantee"
_FORGED = "AQpAc2lnbmluZy1ncmFudC10b2tlbi10aGF0LW5vLWtleS1oYXMtbWludGVk"
_MESSAGE = b"invoice 0042 approved"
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


def _denied(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(out)!r}")


def _session_creds(sts, role_arn: str) -> dict:
    """Assume ``role_arn``, waiting a bounded number of times for its trust policy to take."""
    delay = 1
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return {
                "aws_access_key_id": got["AccessKeyId"],
                "aws_secret_access_key": got["SecretAccessKey"],
                "aws_session_token": got["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8)
    raise AssertionError("role could not be assumed")


def _own_key(ctx, kms, usage: str, spec: str, label: str) -> tuple[str, str]:
    """Create a key of ``spec``, register its scheduled deletion, return (id, arn)."""
    meta = kms.create_key(
        Description=f"sim2real-{label}",
        KeyUsage=usage,
        KeySpec=spec,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    kid = meta["KeyId"]
    ctx.on_cleanup(
        _teardown(
            lambda: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    assert _KEY_ID.fullmatch(kid), f"CreateKey minted a {spec} key id of {len(kid)} chars"
    assert meta["Arn"] == f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{kid}", (
        f"the {spec} key's ARN is not this Region, account and key id"
    )
    return kid, meta["Arn"]


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A principal outside the key policy is refused Sign and VerifyMac when it presents a grant
    token no key issued; with a fresh grant's token its MAC verifies and the signature it makes
    verifies under the key owner.
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-behav-kms-sggt-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    sign_id, sign_arn = _own_key(ctx, kms, "SIGN_VERIFY", "ECC_NIST_P256", f"{role_name}-sign")
    mac_id, mac_arn = _own_key(ctx, kms, "GENERATE_VERIFY_MAC", "HMAC_256", f"{role_name}-mac")

    mac = kms.generate_mac(KeyId=mac_id, Message=_MESSAGE, MacAlgorithm="HMAC_SHA_256")["Mac"]
    owner_sig = kms.sign(
        KeyId=sign_id, Message=_MESSAGE, MessageType="RAW", SigningAlgorithm="ECDSA_SHA_256",
        GrantTokens=[_FORGED],
    )
    assert owner_sig["KeyId"] == sign_arn, f"owner signature names key {owner_sig['KeyId']!r}"
    owner_mac = kms.verify_mac(
        KeyId=mac_id, Message=_MESSAGE, MacAlgorithm="HMAC_SHA_256", Mac=mac,
        GrantTokens=[_FORGED],
    )
    assert (owner_mac["KeyId"], owner_mac["MacValid"]) == (mac_arn, True), (
        f"owner VerifyMac answered key {owner_mac['KeyId']!r}, valid {owner_mac['MacValid']!r}"
    )

    peer = ctx.client("kms", creds=_session_creds(ctx.client("sts"), role_arn))
    who = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"

    def sign(tokens):
        return peer.sign(
            KeyId=sign_id, Message=_MESSAGE, MessageType="RAW",
            SigningAlgorithm="ECDSA_SHA_256", GrantTokens=tokens,
        )

    def verify_mac(tokens):
        return peer.verify_mac(
            KeyId=mac_id, Message=_MESSAGE, MacAlgorithm="HMAC_SHA_256", Mac=mac,
            GrantTokens=tokens,
        )

    for action, arn, attempt in (("Sign", sign_arn, sign), ("VerifyMac", mac_arn, verify_mac)):
        got = _denied(lambda a=attempt: a([_FORGED]))
        want = (
            "AccessDeniedException",
            f"User: {who} is not authorized to perform: kms:{action} on resource: {arn} "
            f"because no identity-based policy allows the kms:{action} action",
        )
        assert got == want, f"{action} with a token no key issued answered {got!r}"

    for kid in (sign_id, mac_id):
        held = kms.list_grants(KeyId=kid)["Grants"]
        assert held == [], f"a key holds {len(held)} grant(s) before any was created"

    sign_grant = kms.create_grant(KeyId=sign_id, GranteePrincipal=role_arn, Operations=["Sign"])
    ctx.on_cleanup(
        _teardown(
            lambda g=sign_grant["GrantId"]: kms.revoke_grant(KeyId=sign_id, GrantId=g),
            "NotFoundException",
        )
    )
    mac_grant = kms.create_grant(
        KeyId=mac_id, GranteePrincipal=role_arn, Operations=["VerifyMac"]
    )
    ctx.on_cleanup(
        _teardown(
            lambda g=mac_grant["GrantId"]: kms.revoke_grant(KeyId=mac_id, GrantId=g),
            "NotFoundException",
        )
    )
    for grant in (sign_grant, mac_grant):
        assert _GRANT_ID.fullmatch(grant["GrantId"]), (
            f"CreateGrant minted a {len(grant['GrantId'])}-char grant id"
        )
        assert grant["GrantToken"], "CreateGrant returned no grant token"

    signed = sign([sign_grant["GrantToken"]])
    assert signed["KeyId"] == sign_arn, f"grantee signature names key {signed['KeyId']!r}"
    checked = kms.verify(
        KeyId=sign_id, Message=_MESSAGE, MessageType="RAW", Signature=signed["Signature"],
        SigningAlgorithm="ECDSA_SHA_256",
    )
    assert checked["SignatureValid"] is True, f"owner Verify answered {checked!r}"

    mac_ok = verify_mac([mac_grant["GrantToken"]])
    assert (mac_ok["KeyId"], mac_ok["MacValid"]) == (mac_arn, True), (
        f"grantee VerifyMac answered key {mac_ok['KeyId']!r}, valid {mac_ok['MacValid']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
