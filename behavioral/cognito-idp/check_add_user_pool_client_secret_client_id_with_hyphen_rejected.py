"""add-user-pool-client-secret-client-id-with-hyphen-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-user-pool-client-secret-client-id-with-hyphen-rejected"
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


def _secret_ids(idp, pool_id: str, client_id: str) -> list[str]:
    ids: list[str] = []
    kwargs = {"UserPoolId": pool_id, "ClientId": client_id}
    while True:
        page = idp.list_user_pool_client_secrets(**kwargs)
        ids.extend(d["ClientSecretId"] for d in page["ClientSecrets"])
        if not page.get("NextToken"):
            return sorted(ids)
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddUserPoolClientSecret refuses a client id holding a hyphen, outside the [\\w+]+ pattern,
    without adding a secret; a well-formed unknown id reaches the lookup and the real id succeeds.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-secretpat-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="confidential-backend", GenerateSecret=True
    )["UserPoolClient"]["ClientId"]
    before = _secret_ids(idp, pool_id, client_id)
    assert len(before) == 1, f"a client created with a secret lists {len(before)} secrets"

    hyphenated = client_id[:8] + "-" + client_id[9:]
    code, message = _refusal(
        lambda: idp.add_user_pool_client_secret(UserPoolId=pool_id, ClientId=hyphenated)
    )
    expected = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{hyphenated}' at 'clientId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [\\w+]+",
    )
    assert (code, message) == expected, f"a client id with a hyphen gave {(code, message)!r}"

    plus_form = client_id[:8] + "+" + client_id[9:]
    code, message = _refusal(
        lambda: idp.add_user_pool_client_secret(UserPoolId=pool_id, ClientId=plus_form)
    )
    absent = ("ResourceNotFoundException", f"User pool client {plus_form} does not exist.")
    assert (code, message) == absent, (
        f"a well-formed unknown client id gave {(code, message)!r}"
    )

    after_refusals = _secret_ids(idp, pool_id, client_id)
    assert after_refusals == before, (
        f"the refused calls changed the client's secrets from {len(before)} to {len(after_refusals)}"
    )

    added = idp.add_user_pool_client_secret(UserPoolId=pool_id, ClientId=client_id)
    new_id = added["ClientSecretDescriptor"]["ClientSecretId"]
    assert new_id.startswith(client_id + "--"), "the new secret id does not follow <client-id>--<time>"
    final = _secret_ids(idp, pool_id, client_id)
    assert final == sorted(before + [new_id]), (
        f"after adding one secret the client lists {len(final)} secrets, expected {len(before) + 1}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
