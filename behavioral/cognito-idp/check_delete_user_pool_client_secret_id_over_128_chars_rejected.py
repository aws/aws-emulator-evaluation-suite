"""delete-user-pool-client-secret-id-over-128-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-pool-client-secret-id-over-128-chars-rejected"
GROUP = "client-secret-id-length-bound"
SERVICES = ["cognito-idp"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ignore_gone(undo, *gone_codes):
    """A cleanup that runs ``undo`` and tolerates only the listed not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _secret_ids(idp, pool_id, client_id):
    ids, token = set(), None
    while True:
        extra = {"NextToken": token} if token else {}
        page = idp.list_user_pool_client_secrets(UserPoolId=pool_id, ClientId=client_id, **extra)
        ids |= {d["ClientSecretId"] for d in page.get("ClientSecrets", [])}
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteUserPoolClientSecret refuses a 129-character secret id and leaves both of the
    client's secrets in place, while deleting one by its real id removes exactly that secret.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-secidlen-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _ignore_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="rotating-app", GenerateSecret=True
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _ignore_gone(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )
    first = _secret_ids(idp, pool_id, client_id)
    assert len(first) == 1, f"a new client with a generated secret lists {len(first)} secrets"
    added = idp.add_user_pool_client_secret(UserPoolId=pool_id, ClientId=client_id)
    second_id = added["ClientSecretDescriptor"]["ClientSecretId"]
    both = _secret_ids(idp, pool_id, client_id)
    assert both == first | {second_id} and len(both) == 2, (
        f"after adding a secret the client lists {len(both)} secrets, expected 2"
    )

    got = _refusal(
        lambda: idp.delete_user_pool_client_secret(
            UserPoolId=pool_id, ClientId=client_id, ClientSecretId="z" * 129
        )
    )
    assert got == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{'z' * 129}' at 'clientSecretId' failed to satisfy "
        "constraint: Member must have length less than or equal to 128",
    ), (
        f"a 129-character ClientSecretId answered {got!r}"
    )
    got = _refusal(
        lambda: idp.delete_user_pool_client_secret(
            UserPoolId=pool_id, ClientId=client_id, ClientSecretId="z" * 128
        )
    )
    assert got == ("ResourceNotFoundException", "Client secret does not exist"), (
        f"a 128-character unknown ClientSecretId answered {got!r}"
    )
    held = _secret_ids(idp, pool_id, client_id)
    assert held == both, f"the refused deletes changed the secret count from 2 to {len(held)}"

    idp.delete_user_pool_client_secret(
        UserPoolId=pool_id, ClientId=client_id, ClientSecretId=second_id
    )
    left = _secret_ids(idp, pool_id, client_id)
    assert left == first, (
        f"deleting the added secret left {len(left)} secrets; the original one "
        f"{'is' if first <= left else 'is not'} among them"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
