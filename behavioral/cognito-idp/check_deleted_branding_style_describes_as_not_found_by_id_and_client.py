"""deleted-branding-style-describes-as-not-found-by-id-and-client."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-branding-style-describes-as-not-found-by-id-and-client"
GROUP = "managed-login"
SERVICES = ["cognito-idp"]

_STYLE_ID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _not_found(got: tuple, head: str, what: str) -> None:
    """``got`` is a 400 ResourceNotFoundException whose message reads ``<head>... does not exist.``."""
    code, msg, status = got
    assert (code, status) == ("ResourceNotFoundException", 400), f"{what}: got {got!r}"
    tail = " does not exist."
    assert msg.startswith(head) and msg.endswith(tail), f"{what}: message {msg!r}"
    assert " " not in msg[len(head):-len(tail)].strip(), f"{what}: message {msg!r}"


def _refusal(fn) -> tuple:
    """``(code, message, http status)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, but the call succeeded with {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once its branding style is deleted, an app client's style is not found by id or by
    client (HTTP 400 each), and a new style for the same client then describes under a new id.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-brand-pool-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"[\w-]+_[0-9a-zA-Z]+", pool_id), f"pool id of unexpected shape: {pool_id!r}"
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-brand-app-")
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[0-9a-z]+", client_id), f"client id of unexpected shape: {client_id!r}"

    first = idp.create_managed_login_branding(
        UserPoolId=pool_id, ClientId=client_id, UseCognitoProvidedValues=True
    )["ManagedLoginBranding"]["ManagedLoginBrandingId"]
    assert _STYLE_ID.fullmatch(first), f"style id of unexpected shape: {first!r}"
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_managed_login_branding(UserPoolId=pool_id, ManagedLoginBrandingId=first),
        "ResourceNotFoundException",
    ))

    # Control: the live style answers both reads.
    by_id = idp.describe_managed_login_branding(UserPoolId=pool_id, ManagedLoginBrandingId=first)
    assert by_id["ManagedLoginBranding"]["ManagedLoginBrandingId"] == first, (
        f"DescribeManagedLoginBranding of the live style returned {by_id['ManagedLoginBranding']!r}"
    )
    by_client = idp.describe_managed_login_branding_by_client(UserPoolId=pool_id, ClientId=client_id)
    assert by_client["ManagedLoginBranding"]["ManagedLoginBrandingId"] == first, (
        f"DescribeManagedLoginBrandingByClient returned {by_client['ManagedLoginBranding']!r}"
    )

    idp.delete_managed_login_branding(UserPoolId=pool_id, ManagedLoginBrandingId=first)

    gone = _refusal(lambda: idp.describe_managed_login_branding(
        UserPoolId=pool_id, ManagedLoginBrandingId=first
    ))
    _not_found(gone, "ManagedLoginBranding", "describing the deleted style by id")
    gone_client = _refusal(lambda: idp.describe_managed_login_branding_by_client(
        UserPoolId=pool_id, ClientId=client_id
    ))
    _not_found(gone_client, "ManagedLoginBranding for client ", "describing the deleted style by client")

    second = idp.create_managed_login_branding(
        UserPoolId=pool_id, ClientId=client_id, UseCognitoProvidedValues=True
    )["ManagedLoginBranding"]["ManagedLoginBrandingId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_managed_login_branding(UserPoolId=pool_id, ManagedLoginBrandingId=second),
        "ResourceNotFoundException",
    ))
    assert _STYLE_ID.fullmatch(second), f"style id of unexpected shape: {second!r}"
    assert second != first, "the replacement style reused the deleted style's id"
    again = idp.describe_managed_login_branding_by_client(UserPoolId=pool_id, ClientId=client_id)
    assert again["ManagedLoginBranding"]["ManagedLoginBrandingId"] == second, (
        f"after re-creating, the client's style is {again['ManagedLoginBranding']!r}"
    )
    still_gone = _refusal(lambda: idp.describe_managed_login_branding(
        UserPoolId=pool_id, ManagedLoginBrandingId=first
    ))
    _not_found(still_gone, "ManagedLoginBranding", "the deleted id once the client had a new style")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
