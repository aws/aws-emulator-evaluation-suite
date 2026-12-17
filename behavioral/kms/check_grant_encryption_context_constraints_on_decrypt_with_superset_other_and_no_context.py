"""grant-encryption-context-constraints-on-decrypt-with-superset-other-and-no-context."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grant-encryption-context-constraints-on-decrypt-with-superset-other-and-no-context"
GROUP = "overly-permissive"
SERVICES = ["kms"]

SESSION = "sim2real-behav-ecgrant"
_PACE_S = 2
_PROPAGATION = frozenset({"UnrecognizedClientException", "InvalidSignatureException"})

# The contexts the owner encrypts under; each grantee decrypts each ciphertext with its own context.
_CONTEXTS = {
    "same": {"dept": "it"},
    "superset": {"dept": "it", "team": "ops"},
    "other": {"dept": "hr"},
    "none": {},
}
_CONSTRAINT = {"dept": "it"}
# (grant constraint kind, context name) -> expected: "allowed" or "denied"
_EXPECTED = {
    ("EncryptionContextSubset", "same"): "allowed",
    ("EncryptionContextSubset", "superset"): "allowed",
    ("EncryptionContextSubset", "other"): "denied",
    ("EncryptionContextSubset", "none"): "denied",
    ("EncryptionContextEquals", "same"): "allowed",
    ("EncryptionContextEquals", "superset"): "denied",
    ("EncryptionContextEquals", "other"): "denied",
    ("EncryptionContextEquals", "none"): "denied",
}


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A Decrypt grant's EncryptionContextSubset admits the constraint's pairs plus extra ones,
    while EncryptionContextEquals admits exactly those pairs; another value or no context is
    AccessDeniedException for both, and the owner still decrypts every ciphertext.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/grants.html
    """
    account = ctx.account
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    key_arn = kms.create_key(Description=CHECK, Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
                             )["KeyMetadata"]["Arn"]
    # Registered first, so it runs last, after the grants and roles are gone.
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_arn, PendingWindowInDays=7),
        "NotFoundException"))

    plaintext = b"grant constraint probe"
    blobs = {}
    for name, context in _CONTEXTS.items():
        blobs[name] = kms.encrypt(KeyId=key_arn, Plaintext=plaintext,
                                  EncryptionContext=context)["CiphertextBlob"]

    observed = {}
    session_arns = {}
    for kind in ("EncryptionContextSubset", "EncryptionContextEquals"):
        time.sleep(_PACE_S)  # pacing between mutating calls
        role_name, role_arn = _create_role(ctx, iam, account, kind)
        session_arns[kind] = f"arn:aws:sts::{account}:assumed-role/{role_name}/{SESSION}"
        time.sleep(_PACE_S)
        grant = _create_grant(ctx, kms, key_arn, role_arn, {kind: _CONSTRAINT})
        ctx.on_cleanup(_teardown(
            lambda gid=grant["GrantId"]: kms.revoke_grant(KeyId=key_arn, GrantId=gid),
            "NotFoundException"))
        grantee = ctx.client("kms", creds=_assume(ctx, role_arn))
        token = grant["GrantToken"]
        for name, context in _CONTEXTS.items():
            observed[(kind, name)] = _outcome(
                ctx, lambda b=blobs[name], c=context, k=grantee, t=token: k.decrypt(
                    KeyId=key_arn, CiphertextBlob=b, EncryptionContext=c, GrantTokens=[t],
                )["Plaintext"])

    wrong = []
    for (kind, name), expected in _EXPECTED.items():
        if expected == "allowed":
            want = ("OK", plaintext)
        else:
            want = ("AccessDeniedException",
                    f"User: {session_arns[kind]} is not authorized to perform: kms:Decrypt on "
                    f"resource: {key_arn} because no identity-based policy allows the kms:Decrypt "
                    f"action")
        if observed[(kind, name)] != want:
            got = repr(observed[(kind, name)]).replace(session_arns[kind], "<grantee>")
            wrong.append(f"{kind} with the {name} context: got {got.replace(key_arn, '<key>')}")
    # Only the mismatches, with the session and key ARNs abbreviated, so every one fits the report.
    assert not wrong, "; ".join(wrong)

    # The refusals are the grants' constraints, not the ciphertexts: the owner decrypts each one.
    for name, context in _CONTEXTS.items():
        back = kms.decrypt(KeyId=key_arn, CiphertextBlob=blobs[name],
                           EncryptionContext=context)["Plaintext"]
        assert back == plaintext, f"the owner decrypted the {name} ciphertext to {back!r}"


def _budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _outcome(ctx, fn):
    """("OK", result) or (code, message); only a fresh credential's codes are retried."""
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        try:
            return "OK", fn()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            if err.get("Code") in _PROPAGATION and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return err.get("Code"), _plain(err.get("Message", ""))


def _create_role(ctx, iam, account, kind):
    """A role with no policy of its own: whatever it decrypts, its grant allows."""
    name = ctx.unique_name(f"sim2real-behav-ec{kind[-6:].lower()}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _create_grant(ctx, kms, key_arn, grantee_arn, constraints):
    """CreateGrant, retried while KMS does not yet know a role created moments ago."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    while True:
        try:
            return kms.create_grant(KeyId=key_arn, GranteePrincipal=grantee_arn,
                                    Operations=["Decrypt"], Constraints=constraints)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidArnException" or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _assume(ctx, role_arn):
    sts = ctx.client("sts")
    deadline = time.monotonic() + _budget(ctx, 90.0)
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        time.sleep(_PACE_S)  # pacing between mutating calls
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
