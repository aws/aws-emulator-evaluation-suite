"""ecsm-kms-grant-unlocks-secret-until-revoked."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsm-kms-grant-unlocks-secret-until-revoked"
GROUP = "kms-envelope-authorization"
SERVICES = ["iam", "kms", "secretsmanager", "sts"]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A KMS Decrypt grant unlocks GetSecretValue for a role with no KMS permission in any policy,
    ListGrants reports exactly that grant, and RevokeGrant brings back AccessDeniedException.
    """
    kms = ctx.client("kms")
    key = _new_key(ctx, CHECK)
    secret = _new_secret(ctx, "sim2real-ecsm-grant-", "grant-route", key["Arn"])
    role, role_arn = _new_role(ctx, "sim2real-ecsm-grant-")
    _put_policy(ctx, role, "secrets-read", [
        {"Effect": "Allow", "Action": _SM_READ, "Resource": "*"}])
    sm = ctx.client("secretsmanager", creds=_assume(ctx, role_arn))
    _poll(lambda: _outcome(lambda: sm.describe_secret(SecretId=secret)), lambda o: o == "OK",
          timeout_s=_budget_s(ctx, 90.0),
          description="DescribeSecret as the role (Secrets Manager grant live)")
    before, message = _refusal(lambda: sm.get_secret_value(SecretId=secret))
    assert before == "AccessDeniedException", f"pre-grant read: {before!r}: {message!r}"
    assert message == "Access to KMS is not allowed", f"pre-grant read message: {message!r}"

    grant = kms.create_grant(KeyId=key["Arn"], GranteePrincipal=role_arn, Operations=["Decrypt"],
                             Name=ctx.unique_name("sim2real-ecsm-"))
    ctx.on_cleanup(lambda: _revoke_grant(ctx, key["Arn"], grant["GrantId"]))
    grants = kms.list_grants(KeyId=key["Arn"])["Grants"]
    assert [(g["GrantId"], g["GranteePrincipal"], g["Operations"]) for g in grants] == [
        (grant["GrantId"], role_arn, ["Decrypt"])], f"ListGrants reports {grants!r}"

    # The value is taken from the read that succeeded: real AWS can answer a single read with a
    # transient UnrecognizedClientException for the fresh session token.
    granted, value = _poll(lambda: _read_secret(sm, secret),
                           lambda o: o[0] == "OK", timeout_s=_budget_s(ctx, 90.0),
                           description="GetSecretValue under the grant")
    assert granted == "OK", f"the Decrypt grant must unlock the read, got {granted!r}"
    assert value == "grant-route", f"expected 'grant-route', got {value!r}"

    kms.revoke_grant(KeyId=key["Arn"], GrantId=grant["GrantId"])
    revoked, message = _poll(lambda: _outcome_and_message(lambda: sm.get_secret_value(SecretId=secret)),
                             lambda o: o[0] not in ("OK", _TRANSIENT_TOKEN_CODE), timeout_s=_budget_s(ctx, 90.0),
                             description="GetSecretValue after RevokeGrant")
    assert revoked == "AccessDeniedException", f"after RevokeGrant the read is {revoked!r}"
    assert message == "Access to KMS is not allowed", f"after RevokeGrant the read message is {message!r}"
    left = kms.list_grants(KeyId=key["Arn"])["Grants"]
    assert left == [], f"ListGrants still reports {left!r} after RevokeGrant"


_SCENARIO = "ec-secrets-manager-exit-code-error"


def _kms_tags() -> list[dict[str, str]]:
    """KMS spells tags TagKey/TagValue. A key's only handle is a server-minted id, so the tag is
    what lets a leftover be found."""
    return [{"TagKey": "sim2real", "TagValue": _SCENARIO}]


def _new_key(ctx, label: str) -> dict:
    """A symmetric CMK with the DEFAULT key policy (the account root delegated kms:*), which is
    what CDK's kms.Key synthesises: identity policies alone then decide who may use it."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=f"sim2real {label}", Tags=_kms_tags())["KeyMetadata"]
    ctx.on_cleanup(lambda: _schedule_deletion(ctx, meta["KeyId"]))
    return meta


def _schedule_deletion(ctx, key_id: str) -> None:
    """7 days is the AWS minimum pending window."""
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
            raise RuntimeError(f"schedule_key_deletion({key_id}) failed: {exc}") from exc


def _revoke_grant(ctx, key_arn: str, grant_id: str) -> None:
    """The check revokes the grant itself, so a grant already gone is the goal state."""
    try:
        ctx.client("kms").revoke_grant(KeyId=key_arn, GrantId=grant_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NotFoundException", "InvalidGrantIdException"):
            raise RuntimeError(f"revoke_grant({grant_id}) failed: {exc}") from exc


def _new_secret(ctx, prefix: str, value: str, key: str | None = None) -> str:
    """A secret under ``key`` (any form KMS accepts), or under aws/secretsmanager when None."""
    kwargs = {"Name": ctx.unique_name(prefix), "SecretString": value,
              "Tags": [{"Key": "sim2real", "Value": _SCENARIO}]}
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
            raise RuntimeError(f"delete_secret({arn}) failed: {exc}") from exc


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
        Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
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
            raise RuntimeError(f"could not delete role {name}: {exc}") from exc


def _put_policy(ctx, role: str, policy: str, statements: list[dict]) -> None:
    ctx.client("iam").put_role_policy(
        RoleName=role, PolicyName=policy,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))


#: Secrets Manager read, and nothing on KMS.
_SM_READ = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]


def _assume(ctx, role_arn: str) -> dict:
    """Session credentials for ``role_arn``. A fresh role or trust edit is not assumable for some
    seconds and no API reports when it becomes so, so retry the specific refusal, bounded."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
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


# A fresh session token can be answered with this for a single request; it says nothing about
# the grant, so the polls read again.
_TRANSIENT_TOKEN_CODE = "UnrecognizedClientException"


def _read_secret(sm, secret: str) -> tuple[str, str]:
    """("OK", SecretString) on success, else (the AWS error code, "")."""
    try:
        return "OK", sm.get_secret_value(SecretId=secret)["SecretString"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], ""


def _outcome_and_message(fn) -> tuple[str, str]:
    """("OK", "") on success, else the AWS error (code, message)."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "OK", ""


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
    last = probe()
    while not predicate(last):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)
        last = probe()
    return last


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
