"""admin-list-devices-empty-pagination-token-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-list-devices-empty-pagination-token-rejected"
GROUP = "device-listing-validation"
SERVICES = ["cognito-idp"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, but should have been refused: {got!r}")


def _gone_ok(undo, code: str):
    """A cleanup running ``undo``; only ``code`` means the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminListDevices refuses an empty PaginationToken with InvalidParameterException naming the
    one-character minimum, while the same listing without a token returns the user's empty device
    list on a pool that tracks devices."""
    # Client-side length checks would stop the empty token before it reaches the service.
    idp = ctx.client("cognito-idp", config=Config(parameter_validation=False))
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devlist-tok-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False,
                             "DeviceOnlyRememberedOnUserPrompt": False},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-devlist-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                            "UserNotFoundException"))

    listing = idp.admin_list_devices(UserPoolId=pool_id, Username=username, Limit=5)
    assert listing.get("Devices") == [], (
        f"a user who never signed in lists devices {listing.get('Devices')!r}, expected []"
    )
    assert "PaginationToken" not in listing, "an empty device list still returned a PaginationToken"

    got = _refusal(lambda: idp.admin_list_devices(
        UserPoolId=pool_id, Username=username, Limit=5, PaginationToken=""))
    want = (
        "InvalidParameterException",
        "2 validation errors detected: Value '' at 'paginationToken' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [\\S]+; Value '' at 'paginationToken' "
        "failed to satisfy constraint: Member must have length greater than or equal to 1",
    )
    assert got == want, f"an empty PaginationToken was refused with {got!r}, expected {want!r}"

    # One character clears the length floor, so the token itself is decoded and refused.
    neighbour = _refusal(lambda: idp.admin_list_devices(
        UserPoolId=pool_id, Username=username, Limit=5, PaginationToken="x"))
    assert neighbour == (
        "InvalidParameterException",
        "Pagination token exception in operation 'ListDevices': decoding error; possible "
        "tampering detected",
    ), (
        f"a one-character PaginationToken was answered {neighbour!r}"
    )

    again = idp.admin_list_devices(UserPoolId=pool_id, Username=username, Limit=5)
    assert again.get("Devices") == [], (
        f"after the refused page request the listing returned {again.get('Devices')!r}, expected []"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
