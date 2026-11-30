"""delete-user-with-only-an-inactive-access-key-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-with-only-an-inactive-access-key-rejected"
GROUP = "identity-validation"
SERVICES = ["iam"]

_HAS_KEYS = "Cannot delete entity, must delete access keys first."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deactivating a user's only access key does not unblock DeleteUser: it stays DeleteConflict until
    the key is deleted, so an access review that only disables keys cannot remove the user.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-inactkey-")
    uid = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["UserId"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    key = iam.create_access_key(UserName=user)["AccessKey"]["AccessKeyId"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_access_key(UserName=user, AccessKeyId=key),
                             "NoSuchEntity"))

    iam.update_access_key(UserName=user, AccessKeyId=key, Status="Inactive")
    keys = [(k["AccessKeyId"] == key, k["Status"])
            for k in iam.list_access_keys(UserName=user)["AccessKeyMetadata"]]
    assert keys == [(True, "Inactive")], f"the user's one key must read Inactive; got {keys!r}"

    got = _error(lambda: iam.delete_user(UserName=user))
    assert got == ("DeleteConflict", _HAS_KEYS), (
        f"DeleteUser with only an Inactive key: expected ('DeleteConflict', {_HAS_KEYS!r}), got {got!r}"
    )
    assert iam.get_user(UserName=user)["User"]["UserId"] == uid, "the refused delete changed the user"
    keys = [(k["AccessKeyId"] == key, k["Status"])
            for k in iam.list_access_keys(UserName=user)["AccessKeyMetadata"]]
    assert keys == [(True, "Inactive")], f"the refused delete must leave the key Inactive; got {keys!r}"

    iam.delete_access_key(UserName=user, AccessKeyId=key)
    iam.delete_user(UserName=user)
    gone = ("NoSuchEntity", f"The user with name {user} cannot be found.")
    got = _error(lambda: iam.get_user(UserName=user))
    assert got == gone, f"once the key is deleted the delete must take: expected {gone!r}, got {got!r}"
    got = _error(lambda: iam.create_access_key(UserName=user))
    assert got == gone, f"the deleted user must refuse a new key: expected {gone!r}, got {got!r}"


def _error(fn) -> tuple[str, str]:
    """(code, message) of a call real AWS refuses; an unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found means it is gone."""

    def run_undo() -> None:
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
