"""refresh-rotation-grace-period-range-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-rotation-grace-period-range-rejected"
GROUP = "input-validation"
SERVICES = ["cognito-idp"]

_FLOWS = ["ALLOW_ADMIN_USER_PASSWORD_AUTH"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _client_names(idp, pool_id: str) -> list[str]:
    names: list[str] = []
    kwargs = {"UserPoolId": pool_id, "MaxResults": 60}
    for _ in range(20):
        page = idp.list_user_pool_clients(**kwargs)
        names.extend(c["ClientName"] for c in page["UserPoolClients"])
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("ListUserPoolClients did not finish paginating within 20 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An app client's refresh-token rotation grace period is accepted at 0 and 60 seconds and
    stored as sent; -1 and 61 are refused with InvalidParameterException and create no client.
    """
    idp = ctx.client("cognito-idp")
    raw = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rgrace-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    accepted = {}
    for seconds in (0, 60):
        name = f"grace-ok-{seconds}"
        made = idp.create_user_pool_client(
            UserPoolId=pool_id, ClientName=name, ExplicitAuthFlows=_FLOWS,
            RefreshTokenRotation={"Feature": "ENABLED", "RetryGracePeriodSeconds": seconds},
        )["UserPoolClient"]
        ctx.on_cleanup(_teardown(
            lambda cid=made["ClientId"]: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=cid),
            "ResourceNotFoundException",
        ))
        accepted[name] = made["ClientId"]
        stored = idp.describe_user_pool_client(
            UserPoolId=pool_id, ClientId=made["ClientId"]
        )["UserPoolClient"].get("RefreshTokenRotation")
        assert stored == {"Feature": "ENABLED", "RetryGracePeriodSeconds": seconds}, (
            f"a {seconds}-second grace period was stored as {stored!r}"
        )

    for seconds, bound in ((61, "less than or equal to 60"), (-1, "greater than or equal to 0")):
        name = f"grace-bad-{seconds}"
        try:
            made = raw.create_user_pool_client(
                UserPoolId=pool_id, ClientName=name, ExplicitAuthFlows=_FLOWS,
                RefreshTokenRotation={"Feature": "ENABLED", "RetryGracePeriodSeconds": seconds},
            )["UserPoolClient"]
        except ClientError as exc:
            code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        else:
            idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=made["ClientId"])
            raise AssertionError(f"a {seconds}-second grace period was accepted")
        assert code == "InvalidParameterException", f"a {seconds}-second grace period gave {code!r}"
        expected = (
            f"1 validation error detected: Value '{seconds}' at "
            "'refreshTokenRotation.retryGracePeriodSeconds' failed to satisfy constraint: "
            f"Member must have value {bound}"
        )
        assert message == expected, f"a {seconds}-second grace period gave message {message!r}"

    names = _client_names(idp, pool_id)
    assert sorted(names) == sorted(accepted), (
        f"the pool lists clients {sorted(names)!r}; only {sorted(accepted)!r} were accepted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
