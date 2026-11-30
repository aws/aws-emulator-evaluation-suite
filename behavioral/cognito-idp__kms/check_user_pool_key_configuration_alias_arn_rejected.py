"""user-pool-key-configuration-alias-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-pool-key-configuration-alias-arn-rejected"
GROUP = "encryption-at-rest"
SERVICES = ["cognito-idp", "kms"]


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _grant_policy(account: str) -> str:
    """Key policy: the account administers it, and the user pool service principals may use it."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Administer",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "UserPoolEncryption",
                "Effect": "Allow",
                "Principal": {"Service": ["cognito-idp.amazonaws.com",
                                          "identitystore.amazonaws.com"]},
                "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                           "kms:GenerateDataKeyWithoutPlainText", "kms:DescribeKey"],
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:SourceAccount": account}},
            },
        ],
    })


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion at the shortest window, once."""
    if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
        return
    _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)


def _drop_pool(ctx, idp, pool_id: str) -> None:
    """Delete the pool and poll until it is unreadable, so its key is retired only afterwards."""
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 60.0) - 5.0))
    while True:
        try:
            idp.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted user pool still describes at the cleanup deadline")
        time.sleep(2)


def _aliases_of(ctx, kms, key_id: str) -> list:
    """ListAliases for the key, polled until the new alias is visible (the listing converges late)."""
    deadline = time.monotonic() + max(15.0, min(90.0, (ctx.time_left() or 90.0) - 120.0))
    while True:
        listed = kms.list_aliases(KeyId=key_id)["Aliases"]
        if listed:
            return listed
        if time.monotonic() > deadline:
            raise AssertionError("ListAliases never listed an alias for the key it was created on")
        time.sleep(2)


def _ids_by_name(idp, names: tuple) -> dict:
    """Ids of the user pools carrying each of ``names``, from one pass over every page."""
    found, token = {n: [] for n in names}, None
    while True:
        page = idp.list_user_pools(MaxResults=60, **({"NextToken": token} if token else {}))
        for p in page["UserPools"]:
            if p["Name"] in found:
                found[p["Name"]].append(p["Id"])
        token = page.get("NextToken")
        if not token:
            return found


def _listing_once_present(ctx, idp, present: str, absent: str) -> dict:
    """ListUserPools polled until ``present`` is listed; ``absent`` is read in that same pass."""
    deadline = time.monotonic() + max(15.0, min(90.0, (ctx.time_left() or 90.0) - 90.0))
    while True:
        seen = _ids_by_name(idp, (present, absent))
        if seen[present] or time.monotonic() > deadline:
            return seen
        time.sleep(2)


def _refusal(ctx, idp, name: str, key_ref: str) -> tuple:
    """``(code, message)`` of a CreateUserPool expected to fail; an accepted pool is removed, then raises."""
    try:
        made = idp.create_user_pool(
            PoolName=name, UserPoolTags={"sim2real": CHECK},
            KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_ref},
        )["UserPool"]["Id"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    _on_cleanup(ctx, lambda pid=made: _drop_pool(ctx, idp, pid))
    raise AssertionError("CreateUserPool accepted an alias ARN as KeyConfiguration.KmsKeyArn")


def _create_encrypted_pool(ctx, idp, name: str, key_arn: str) -> str:
    """CreateUserPool with the key ARN, retried a bounded number of times while a new grant settles."""
    delay = 1.0
    for attempt in range(8):
        try:
            pool_id = idp.create_user_pool(
                PoolName=name, UserPoolTags={"sim2real": CHECK},
                KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
            )["UserPool"]["Id"]
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7
                    or (ctx.time_left() or 300.0) < 30.0):
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        _on_cleanup(ctx, lambda pid=pool_id: _drop_pool(ctx, idp, pid))
        return pool_id
    raise AssertionError("CreateUserPool with the key ARN never succeeded")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """User pool encryption takes a KMS key ARN, never an alias: CreateUserPool refuses the alias ARN
    of a key it accepts by key ARN, and creates no pool for the refused request.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/data-protection.html
    """
    _FAILED_TEARDOWNS.clear()
    idp, kms = ctx.client("cognito-idp"), ctx.client("kms")

    key = kms.create_key(
        Description="sim2real user pool key referenced through an alias",
        Policy=_grant_policy(ctx.account),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn, key_id = key["Arn"], key["KeyId"]
    _on_cleanup(ctx, lambda kid=key_id: _retire_key(kms, kid))

    alias_name = "alias/" + ctx.unique_name("sim2real-pool-key-")
    kms.create_alias(AliasName=alias_name, TargetKeyId=key_id)
    _on_cleanup(ctx, _teardown(lambda a=alias_name: kms.delete_alias(AliasName=a),
                             "NotFoundException"))
    alias_arn = f"arn:{key_arn.split(':')[1]}:kms:{ctx.region}:{ctx.account}:{alias_name}"
    listed = _aliases_of(ctx, kms, key_id)
    assert [(a["AliasName"], a["AliasArn"], a["TargetKeyId"]) for a in listed] == [
        (alias_name, alias_arn, key_id)], (
        f"ListAliases for the new key returned {len(listed)} alias(es) that are not exactly the one "
        f"created: names {[a['AliasName'] == alias_name for a in listed]!r}"
    )

    accepted_name = ctx.unique_name("sim2real-key-arn-")
    accepted = _create_encrypted_pool(ctx, idp, accepted_name, key_arn)
    reported = idp.describe_user_pool(UserPoolId=accepted)["UserPool"]
    assert (reported["Name"], reported.get("KeyConfiguration")) == (
        accepted_name, {"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn}), (
        f"the pool created with the key ARN describes KeyConfiguration "
        f"{reported.get('KeyConfiguration', {}).get('KeyType')!r} with a key ARN equal to the "
        f"created one: {reported.get('KeyConfiguration', {}).get('KmsKeyArn') == key_arn!r}"
    )

    refused_name = ctx.unique_name("sim2real-alias-arn-")
    got = _refusal(ctx, idp, refused_name, alias_arn)
    expected = ("InvalidParameterException",
                f"KMS key {alias_arn} is an alias. Specify the ARN of the KMS key instead.")
    assert got == expected, (
        f"CreateUserPool with the key's alias ARN answered code {got[0]!r}, message "
        f"{got[1].replace(ctx.account, '<account>')!r}"
    )
    seen = _listing_once_present(ctx, idp, accepted_name, refused_name)
    assert seen == {accepted_name: [accepted], refused_name: []}, (
        f"ListUserPools lists {len(seen[accepted_name])} pool(s) under the accepted name (the "
        f"created one among them: {accepted in seen[accepted_name]!r}) and "
        f"{len(seen[refused_name])} under the name of the refused CreateUserPool"
    )

    again = idp.describe_user_pool(UserPoolId=accepted)["UserPool"].get("KeyConfiguration")
    assert again == {"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn}, (
        f"after the refusal the accepted pool describes KeyType {(again or {}).get('KeyType')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
