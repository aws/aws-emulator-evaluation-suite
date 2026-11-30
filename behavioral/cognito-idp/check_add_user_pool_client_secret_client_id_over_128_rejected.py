"""add-user-pool-client-secret-client-id-over-128-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-user-pool-client-secret-client-id-over-128-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was expected to be refused but it succeeded")


def _secret_count(idp, pool_id: str, client_id: str) -> int:
    total = 0
    kwargs = {"UserPoolId": pool_id, "ClientId": client_id}
    while True:
        page = idp.list_user_pool_client_secrets(**kwargs)
        total += len(page["ClientSecrets"])
        if not page.get("NextToken"):
            return total
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddUserPoolClientSecret refuses a 129-character client id at validation, while a 128-character
    one passes validation and is looked up; neither adds a secret, and the real client id does.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-secretlen-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="rotating-backend", GenerateSecret=True
    )["UserPoolClient"]["ClientId"]
    assert _secret_count(idp, pool_id, client_id) == 1, "a client created with a secret lists other than one"

    filler = (client_id * 8)[:128]
    code, message = _refusal(
        lambda: idp.add_user_pool_client_secret(UserPoolId=pool_id, ClientId=filler)
    )
    absent = ("ResourceNotFoundException", f"User pool client {filler} does not exist.")
    assert (code, message) == absent, (
        f"a 128-character client id gave {(code, message)!r}"
    )

    code, message = _refusal(
        lambda: idp.add_user_pool_client_secret(UserPoolId=pool_id, ClientId=filler + "7")
    )
    expected = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{filler}7' at 'clientId' failed to satisfy "
        "constraint: Member must have length less than or equal to 128",
    )
    assert (code, message) == expected, f"a 129-character client id gave {(code, message)!r}"

    count = _secret_count(idp, pool_id, client_id)
    assert count == 1, f"the refused calls left the client with {count} secrets, expected 1"

    idp.add_user_pool_client_secret(UserPoolId=pool_id, ClientId=client_id)
    count = _secret_count(idp, pool_id, client_id)
    assert count == 2, f"after adding a secret to the real client it lists {count}, expected 2"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
