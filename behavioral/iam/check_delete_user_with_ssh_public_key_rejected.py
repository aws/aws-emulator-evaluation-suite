"""delete-user-with-ssh-public-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-with-ssh-public-key-rejected"
GROUP = "state_machine"
SERVICES = ["iam"]

# A fixed RSA public key: IAM stores only the public half, so no key generation is needed.
_SSH_PUBLIC_KEY = (
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCj8VrjsSfN6V/evgp9kiqPN76pF5/byHgMLmdpW69tNYcgGdZ8Lu"
    "SmfIzeeqyArcCbN4Ffg2F4efoS/fF31ef4SuEBX7NONJthTNIx1edzxyAr84LdgSRxl6X2CgDcpW1YkLGJfvZeGL2i"
    "/PwRAwb0eY3e3T8h3lf92vXleeiLaGRCVgi6mut6htmLTZES37+tseB6Tac5YWbM3NP0+zH/E9g2cjkbmROQE7qrmA"
    "lMJdt9z6THltH9pyjqKxQQ+n/SmAeOdD9TNHhUxjFrF2H+SCiyJEBkoTV2j0IfC0Ka0mgEE9SzWY7Ynn7mGFRke6jB"
    "U+kpV0ihKXNXKAz65P/9 sim2real"
)


_REFUSED = ("DeleteConflict", "Cannot delete entity, must remove referenced objects first.")


def _error_code(fn):
    """The Error ``fn`` raises as ``(code, message)``. An unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteUser is refused DeleteConflict while the user still holds an SSH public key; the user
    and its key both survive the refused call, and the identical delete succeeds once the key is
    removed, leaving the user gone.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUser.html
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-sshdel-")
    iam.create_user(UserName=user)
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    key_id = iam.upload_ssh_public_key(UserName=user, SSHPublicKeyBody=_SSH_PUBLIC_KEY)[
        "SSHPublicKey"
    ]["SSHPublicKeyId"]
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_ssh_public_key(UserName=user, SSHPublicKeyId=key_id), "NoSuchEntity"
        )
    )

    code, message = _error_code(lambda: iam.delete_user(UserName=user))
    assert (code, message) == _REFUSED, f"DeleteUser with an SSH public key returned {(code, message)!r}"
    assert iam.get_user(UserName=user)["User"]["UserName"] == user, "the refused delete kept the user"
    keys = [k["SSHPublicKeyId"] for k in iam.list_ssh_public_keys(UserName=user)["SSHPublicKeys"]]
    assert keys == [key_id], f"the user's SSH key must survive the refused delete, got {keys!r}"

    iam.delete_ssh_public_key(UserName=user, SSHPublicKeyId=key_id)
    iam.delete_user(UserName=user)
    not_found = ("NoSuchEntity", f"The user with name {user} cannot be found.")
    code, message = _error_code(lambda: iam.get_user(UserName=user))
    assert (code, message) == not_found, (
        f"the user must be gone once its SSH key is removed, got {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
