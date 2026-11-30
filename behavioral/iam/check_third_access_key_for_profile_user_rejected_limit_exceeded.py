"""third-access-key-for-profile-user-rejected-limit-exceeded."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "third-access-key-for-profile-user-rejected-limit-exceeded"
GROUP = "identity-validation"
SERVICES = ["iam"]

_QUOTA_MESSAGE = "Cannot exceed quota for AccessKeysPerUser: 2"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The 2-key quota counts a key regardless of status: deactivating one of a user's two
    keys frees no slot, so a third CreateAccessKey is still refused with exactly
    LimitExceeded and the persisted set -- statuses included -- is unchanged.
    """
    iam = ctx.client("iam")
    user, _ = _mint_user(ctx, iam, "sim2real-bap-stg-")
    ids = []
    for _ in range(2):
        k = iam.create_access_key(UserName=user)["AccessKey"]
        ctx.on_cleanup(lambda i=k["AccessKeyId"]: _drop_key(iam, user, i))
        ids.append(k["AccessKeyId"])
    assert len(set(ids)) == 2, f"two CreateAccessKey calls must mint two distinct keys; got {ids!r}"

    deactivated, untouched = ids
    iam.update_access_key(UserName=user, AccessKeyId=deactivated, Status="Inactive")

    code, message = _error(lambda: iam.create_access_key(UserName=user))
    assert code == "LimitExceeded", (
        f"a third access key must be refused with exactly LimitExceeded even with one key "
        f"deactivated; got {code!r}"
    )
    assert message == _QUOTA_MESSAGE, f"a third access key's refusal message must be exact; got {message!r}"

    listed = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
    assert sorted(k["AccessKeyId"] for k in listed) == sorted(ids), (
        f"the refused create must add nothing; ListAccessKeys {sorted(k['AccessKeyId'] for k in listed)!r}"
    )
    statuses = {k["AccessKeyId"]: k["Status"] for k in listed}
    assert statuses[deactivated] == "Inactive", (
        f"the refused create must not reactivate the deactivated key; got {statuses[deactivated]!r}"
    )
    assert statuses[untouched] == "Active", f"the untouched key must stay Active; got {statuses[untouched]!r}"


def _error(fn):
    """Call fn(); return the (Error.Code, Error.Message) of the ClientError it must raise."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


def _mint_user(ctx, iam, prefix: str) -> tuple[str, str]:
    """Create one IAM user and register its teardown immediately. Returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_user(UserName=name)["User"]["Arn"]
    ctx.on_cleanup(lambda: _drop_user(iam, name))
    return name, arn


def _drop_user(iam, name: str) -> None:
    """Teardown: everything that makes DeleteUser raise DeleteConflict goes first."""
    try:
        for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
            iam.delete_access_key(UserName=name, AccessKeyId=k["AccessKeyId"])
        for p in iam.list_user_policies(UserName=name)["PolicyNames"]:
            iam.delete_user_policy(UserName=name, PolicyName=p)
        for p in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]:
            iam.detach_user_policy(UserName=name, PolicyArn=p["PolicyArn"])
        for g in iam.list_groups_for_user(UserName=name)["Groups"]:
            iam.remove_user_from_group(GroupName=g["GroupName"], UserName=name)
        iam.delete_user(UserName=name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise


def _drop_key(iam, user: str, key_id: str) -> None:
    try:
        iam.delete_access_key(UserName=user, AccessKeyId=key_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
