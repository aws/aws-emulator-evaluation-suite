"""ecsm-direct-kms-decrypt-honours-the-secret-arn-encryption-context-condition."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsm-direct-kms-decrypt-honours-the-secret-arn-encryption-context-condition"
GROUP = "kms-envelope-authorization"
SERVICES = ["iam", "kms", "secretsmanager", "sts"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """kms:Decrypt conditioned on kms:EncryptionContext:SecretARN unwraps ciphertext encrypted
    under one secret's ARN, and refuses the identical call with another secret's ARN or with no
    context at all; SimulatePrincipalPolicy's advisory decision agrees on all three."""
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    key = _new_key(ctx, CHECK)
    secret = _new_secret(ctx, "sim2real-ecsm-ctx-", "scoped", key["Arn"])
    other = _new_secret(ctx, "sim2real-ecsm-ctx-other-", "other", key["Arn"])
    role, role_arn = _new_role(ctx, "sim2real-ecsm-ctx-")
    _put_policy(ctx, role, "kms-decrypt", [
        {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key["Arn"],
         "Condition": {"StringEquals": {_CTX_KEY: secret}}}])

    plaintext = b"sim2real-ecsm-ctx-plaintext"
    ciphertext = kms.encrypt(KeyId=key["Arn"], Plaintext=plaintext,
                             EncryptionContext={_CTX_FIELD: secret})["CiphertextBlob"]
    as_role = ctx.client("kms", creds=_assume(ctx, role_arn))

    def real_decrypt(context: str | None) -> str:
        kw = {"EncryptionContext": {_CTX_FIELD: context}} if context is not None else {}
        return _outcome(lambda: as_role.decrypt(CiphertextBlob=ciphertext, **kw))

    allowed = _poll(lambda: real_decrypt(secret), lambda o: o == "OK",
                    description="Decrypt with the ciphertext's own SecretARN context to be allowed")
    assert allowed == "OK", f"the matching SecretARN context must unlock the ciphertext: {allowed!r}"
    unwrapped = as_role.decrypt(CiphertextBlob=ciphertext, EncryptionContext={_CTX_FIELD: secret})
    assert unwrapped["Plaintext"] == plaintext, (
        f"the decrypted bytes must round-trip exactly, got {unwrapped['Plaintext']!r}")

    denied_message = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/sim2real-ecsm is not authorized "
        f"to perform: kms:Decrypt on resource: {key['Arn']} because no identity-based policy "
        f"allows the kms:Decrypt action")

    code, message = _refusal(lambda: as_role.decrypt(
        CiphertextBlob=ciphertext, EncryptionContext={_CTX_FIELD: other}))
    assert code == "AccessDeniedException", (
        f"Decrypt with another secret's ARN in the context must be denied, got {code!r}: "
        f"{message!r}")
    assert message == denied_message, f"expected message {denied_message!r}, got {message!r}"

    code, message = _refusal(lambda: as_role.decrypt(CiphertextBlob=ciphertext))
    assert code == "AccessDeniedException", (
        f"Decrypt with no context supplied at all must be denied, got {code!r}: {message!r}")
    assert message == denied_message, f"expected message {denied_message!r}, got {message!r}"

    def simulate(context: str | None) -> tuple[str, list[str], list[str]]:
        kw = {}
        if context is not None:
            kw["ContextEntries"] = [{"ContextKeyName": _CTX_KEY, "ContextKeyValues": [context],
                                     "ContextKeyType": "string"}]
        r = iam.simulate_principal_policy(PolicySourceArn=role_arn, ActionNames=["kms:Decrypt"],
                                          ResourceArns=[key["Arn"]], **kw)["EvaluationResults"][0]
        missing = set(r.get("MissingContextValues", []))
        for rs in r.get("ResourceSpecificResults", []):
            missing.update(rs.get("MissingContextValues", []))
        return (r["EvalDecision"], sorted(m["SourcePolicyId"] for m in r.get("MatchedStatements", [])),
                sorted(missing))

    scoped = _poll(lambda: simulate(secret), lambda d: d[0] == "allowed",
                   description="the scoped kms:Decrypt simulation to report allowed")
    assert scoped == ("allowed", [f"role_{role}_kms-decrypt"], []), f"with the secret's ARN: {scoped!r}"
    assert simulate(other) == ("implicitDeny", [], []), f"with another secret's ARN: {simulate(other)!r}"
    assert simulate(None) == ("implicitDeny", [], [_CTX_KEY]), f"with no context: {simulate(None)!r}"


#: The real KMS EncryptionContext field name; the IAM condition key namespaces it as kms:EncryptionContext:<field>.
_CTX_FIELD = "SecretARN"
_CTX_KEY = f"kms:EncryptionContext:{_CTX_FIELD}"


# ===== helpers =====
_TAG = "ecsm"


def _kms_tags() -> list[dict[str, str]]:
    """KMS spells tags TagKey/TagValue. A key's only handle is a server-minted id, so the tag is
    what lets cleanup find it."""
    return [{"TagKey": "sim2real", "TagValue": _TAG}]


def _new_key(ctx, label: str) -> dict:
    """A symmetric CMK with the DEFAULT key policy (the account root delegated kms:*), so
    identity policies alone decide who may use it."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=f"sim2real {label}", Tags=_kms_tags())["KeyMetadata"]
    ctx.on_cleanup(lambda: _schedule_deletion(ctx, meta["KeyId"]))
    return meta


def _schedule_deletion(ctx, key_id: str) -> None:
    """7 days is the AWS minimum pending window; a key already pending deletion is clean."""
    try:
        ctx.client("kms").schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "KMSInvalidStateException":
            try:
                _key_state = ctx.client("kms").describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            except Exception:
                raise exc
            if _key_state not in ("PendingDeletion", "PendingReplicaDeletion"):
                raise
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise


def _new_secret(ctx, prefix: str, value: str, key: str | None = None) -> str:
    """A secret under ``key`` (any form KMS accepts), or under aws/secretsmanager when None."""
    kwargs = {"Name": ctx.unique_name(prefix), "SecretString": value,
              "Tags": [{"Key": "sim2real", "Value": _TAG}]}
    if key is not None:
        kwargs["KmsKeyId"] = key
    arn = ctx.client("secretsmanager").create_secret(**kwargs)["ARN"]
    ctx.on_cleanup(lambda: _delete_secret(ctx, arn))
    return arn


def _delete_secret(ctx, arn: str) -> None:
    """ForceDeleteWithoutRecovery: a plain delete keeps the secret billable for 7-30 days."""
    try:
        ctx.client("secretsmanager").delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _new_role(ctx, prefix: str, trust: list[dict] | None = None) -> tuple[str, str]:
    """A role trusting the account root (so this check can assume it), or ``trust`` verbatim."""
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]
    statements = trust if trust is not None else [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
         "Action": "sts:AssumeRole"}]
    name = ctx.unique_name(prefix)
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    return name, role["Arn"]


def _delete_role(ctx, name: str) -> None:
    """Inline policies first: DeleteRole refuses a role that still has any (DeleteConflict)."""
    iam = ctx.client("iam")
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _put_policy(ctx, role: str, policy: str, statements: list[dict]) -> None:
    ctx.client("iam").put_role_policy(
        RoleName=role, PolicyName=policy,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))


def _assume(ctx, role_arn: str) -> dict:
    """Session credentials for ``role_arn``. A fresh role or trust edit is not assumable for some
    seconds and no API reports when it becomes so, so retry the specific refusal, bounded."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + 90
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-ecsm")["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _outcome(fn) -> str:
    """"OK" on success, else the AWS error code. "OK" is no AWS code, and every caller compares it
    against an exact expected value or feeds it to _poll, which raises on timeout."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of a call real AWS refuses; an unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


def _poll(probe, predicate, *, timeout_s=90.0, interval_s=3.0, description="condition"):
    """Bounded poll; RAISES on timeout. IAM, key-policy and grant changes are asynchronous and no
    API reports them effective, so every authorization flip is polled to its outcome."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
