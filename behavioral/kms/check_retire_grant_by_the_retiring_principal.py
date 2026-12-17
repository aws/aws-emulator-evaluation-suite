"""retire-grant-by-the-retiring-principal."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retire-grant-by-the-retiring-principal"
GROUP = "overly-permissive"
SERVICES = ["kms"]

SESSION = "sim2real-behav-retire"
_PACE_S = 2
_POLL_S = 180.0
_PROPAGATION = frozenset({"UnrecognizedClientException", "InvalidSignatureException"})

# (who retires, which grant, expected): "retired" or "denied".
#   first:  Operations [Decrypt], RetiringPrincipal = the retirer role
#   second: Operations [Decrypt, RetireGrant], no RetiringPrincipal
_ATTEMPTS = [
    ("bystander", "first", "denied"),
    ("grantee", "first", "denied"),
    ("retirer", "first", "retired"),
    ("grantee", "second", "retired"),
]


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
    """RetireGrant by grant id is allowed to the grant's retiring principal, and to its grantee
    only when the grant's operations include RetireGrant; an unrelated role and the grantee of a
    Decrypt-only grant are refused and the grant keeps working.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/grant-delete.html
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
    blob = kms.encrypt(KeyId=key_arn, Plaintext=b"retire probe")["CiphertextBlob"]

    roles = {}
    for who in ("grantee", "retirer", "bystander"):
        time.sleep(_PACE_S)  # pacing between mutating calls
        roles[who] = _create_role(ctx, iam, account, who)

    time.sleep(_PACE_S)
    first = _create_grant(ctx, kms, KeyId=key_arn, GranteePrincipal=roles["grantee"][1],
                          RetiringPrincipal=roles["retirer"][1], Operations=["Decrypt"])
    ctx.on_cleanup(_teardown(lambda: kms.revoke_grant(KeyId=key_arn, GrantId=first),
                             "NotFoundException"))
    time.sleep(_PACE_S)
    second = _create_grant(ctx, kms, KeyId=key_arn, GranteePrincipal=roles["grantee"][1],
                           Operations=["Decrypt", "RetireGrant"])
    ctx.on_cleanup(_teardown(lambda: kms.revoke_grant(KeyId=key_arn, GrantId=second),
                             "NotFoundException"))
    grant_ids = {"first": first, "second": second}

    clients = {who: ctx.client("kms", creds=_assume(ctx, arn)) for who, (_, arn) in roles.items()}
    # Both grants in effect for the grantee without a token: KMS knows them everywhere.
    _poll(ctx, lambda: _outcome(ctx, lambda: clients["grantee"].decrypt(
        KeyId=key_arn, CiphertextBlob=blob)["Plaintext"]), lambda r: r == ("OK", b"retire probe"),
        "the grantee decrypting through its grants")
    _poll(ctx, lambda: _grant_ids(kms, key_arn), lambda ids: {first, second} <= ids,
          "both grants listed by ListGrants")

    observed = {}
    for who, grant, _ in _ATTEMPTS:
        if who == "retirer":
            # The refused attempts left the first grant in force for its grantee.
            observed["grantee decrypts after the refusals"] = _outcome(
                ctx, lambda: clients["grantee"].decrypt(KeyId=key_arn,
                                                        CiphertextBlob=blob)["Plaintext"])
        time.sleep(_PACE_S)  # pacing between mutating calls
        observed[(who, grant)] = _outcome(ctx, lambda c=clients[who], g=grant_ids[grant]: (
            c.retire_grant(KeyId=key_arn, GrantId=g), None)[1])
    assert observed["grantee decrypts after the refusals"] == ("OK", b"retire probe"), (
        f"a refused RetireGrant must leave the grant usable; every attempt: {observed!r}"
    )

    for who, grant, expected in _ATTEMPTS:
        if expected == "retired":
            want = ("OK", None)
        else:
            session = f"arn:aws:sts::{account}:assumed-role/{roles[who][0]}/{SESSION}"
            want = ("AccessDeniedException",
                    f"User: {session} is not authorized to perform: kms:RetireGrant on resource: "
                    f"{key_arn} because no identity-based policy allows the kms:RetireGrant action")
        assert observed[(who, grant)] == want, (
            f"RetireGrant of the {grant} grant by the {who}: expected {want!r}, got "
            f"{observed[(who, grant)]!r}; every attempt: {observed!r}"
        )

    # Effect, read independently: both grants leave ListGrants once retired by an allowed caller.
    listed = _poll(ctx, lambda: _grant_ids(kms, key_arn),
                   lambda ids: not ({first, second} & ids), "both grants gone from ListGrants")
    assert not ({first, second} & listed), f"retired grants still listed: {sorted(listed)!r}"


def _grant_ids(kms, key_arn):
    ids = set()
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_arn):
        ids.update(g["GrantId"] for g in page.get("Grants", []))
    return ids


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


def _poll(ctx, probe, predicate, what):
    deadline = time.monotonic() + _budget(ctx, _POLL_S)
    last = probe()
    while not predicate(last):
        if time.monotonic() >= deadline:
            left = ctx.time_left()
            if left is not None and left <= 6.0:
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what} not reached within {_POLL_S}s; last {last!r}")
        time.sleep(2)
        last = probe()
    return last


def _create_role(ctx, iam, account, who):
    """A role with no policy of its own; only grants give it any KMS access."""
    name = ctx.unique_name(f"sim2real-behav-retire-{who}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _create_grant(ctx, kms, **params):
    """CreateGrant's GrantId, retried while KMS does not yet know a role created moments ago."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    while True:
        try:
            return kms.create_grant(**params)["GrantId"]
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
