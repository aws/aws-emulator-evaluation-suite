"""user-pool-unreachable-through-another-region-endpoint."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-pool-unreachable-through-another-region-endpoint"
GROUP = "regionality"
SERVICES = ["cognito-idp"]


def _refusal(fn):
    """(code, message, HTTP status) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _gone(code):
    def undo(fn):
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A user pool without a replica answers only in its home Region: listing its clients or
    renaming one through another Region's endpoint is not found, and the home client keeps its name.
    """
    home = ctx.client("cognito-idp")
    # Any Region other than the pool's own serves; the pool has no replica in either one.
    away_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    away = ctx.client("cognito-idp", region=away_region)
    undo = _gone("ResourceNotFoundException")

    pool_name = ctx.unique_name("sim2real-behav-xr-")
    pool_id = home.create_user_pool(
        PoolName=pool_name, UserPoolTags={"sim2real": pool_name}
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: undo(lambda: home.delete_user_pool(UserPoolId=pool_id)))
    assert pool_id.startswith(f"{ctx.region}_") and len(pool_id) > len(ctx.region) + 1, (
        f"pool id {pool_id!r} does not carry the home Region prefix {ctx.region!r}"
    )

    client_name = ctx.unique_name("sim2real-behav-xrc-")
    client_id = home.create_user_pool_client(UserPoolId=pool_id, ClientName=client_name)[
        "UserPoolClient"
    ]["ClientId"]
    assert client_id.isalnum() and 1 <= len(client_id) <= 128, (
        f"client id has an unexpected shape (length {len(client_id)})"
    )

    listed = home.list_user_pool_clients(UserPoolId=pool_id, MaxResults=10)["UserPoolClients"]
    assert [(c["ClientId"] == client_id, c["ClientName"]) for c in listed] == [(True, client_name)], (
        f"home Region lists {[c['ClientName'] for c in listed]!r}, expected only {client_name!r}"
    )

    code, message, status = _refusal(
        lambda: away.list_user_pool_clients(UserPoolId=pool_id, MaxResults=10)
    )
    assert (code, status) == ("ResourceNotFoundException", 400), (
        f"listing clients through {away_region} gave {code!r} HTTP {status!r}"
    )
    assert message.startswith("User pool ") and message.endswith(" does not exist."), (
        f"listing clients through another Region gave message {message!r}, expected "
        "'User pool <id> does not exist.'"
    )

    renamed = ctx.unique_name("sim2real-behav-xrn-")
    code, message, status = _refusal(
        lambda: away.update_user_pool_client(
            UserPoolId=pool_id, ClientId=client_id, ClientName=renamed
        )
    )
    assert (code, status) == ("ResourceNotFoundException", 400), (
        f"renaming the client through {away_region} gave {code!r} HTTP {status!r}"
    )
    assert message == "", f"renaming through another Region gave message {message!r}, expected none"

    after = home.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
    assert after["ClientName"] == client_name, (
        f"home client is named {after['ClientName']!r} after the refused rename, expected "
        f"{client_name!r}"
    )

    home.update_user_pool_client(UserPoolId=pool_id, ClientId=client_id, ClientName=renamed)
    final = home.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
    assert final["ClientName"] == renamed, (
        f"the identical rename in the home Region left the name {final['ClientName']!r}, "
        f"expected {renamed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
