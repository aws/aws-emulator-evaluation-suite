"""managed-login-branding-invalid-settings-value-rejected."""
from __future__ import annotations

import re
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-login-branding-invalid-settings-value-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]

# A style id is a version-4 UUID.
_BRANDING_ID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)


def _settings(density: str) -> dict:
    return {"categories": {"global": {"colorSchemeMode": "LIGHT", "spacingDensity": density}}}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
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
    """A style whose Settings carry a value outside a setting's allowed set is refused, naming the
    property path, and no style exists for the app client; on create and on update alike.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managed-login-brandingeditor.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mlb-val-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": "managed-login-branding-invalid-settings"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-mlb-val-app-")
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    expected = (
        "InvalidParameterException",
        "Invalid settings provided. Validation errors: "
        "[{property: $.categories.global.spacingDensity, errorType: InvalidValue}]",
    )
    got = _refusal(
        lambda: idp.create_managed_login_branding(
            UserPoolId=pool_id, ClientId=client_id, Settings=_settings("ROOMY")
        )
    )
    assert got == expected, f"create with spacingDensity ROOMY: expected {expected!r}, got {got!r}"

    absent = _refusal(
        lambda: idp.describe_managed_login_branding_by_client(UserPoolId=pool_id, ClientId=client_id)
    )
    not_found = (
        "ResourceNotFoundException",
        f"ManagedLoginBranding for client {client_id} does not exist.",
    )
    assert absent == not_found, (
        f"after the refused create the client should have no style: expected {not_found!r}, "
        f"got {absent!r}"
    )

    # The legal neighbour: the same document with an allowed density is accepted.
    branding_id = idp.create_managed_login_branding(
        UserPoolId=pool_id, ClientId=client_id, Settings=_settings("REGULAR")
    )["ManagedLoginBranding"]["ManagedLoginBrandingId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_managed_login_branding(
                UserPoolId=pool_id, ManagedLoginBrandingId=branding_id
            ),
            "ResourceNotFoundException",
        )
    )
    assert _BRANDING_ID.fullmatch(branding_id), (
        f"the create returned a style id of length {len(branding_id)} that is not a version-4 UUID"
    )

    got = _refusal(
        lambda: idp.update_managed_login_branding(
            UserPoolId=pool_id, ManagedLoginBrandingId=branding_id, Settings=_settings("ROOMY")
        )
    )
    assert got == expected, f"update with spacingDensity ROOMY: expected {expected!r}, got {got!r}"

    stored = idp.describe_managed_login_branding(
        UserPoolId=pool_id, ManagedLoginBrandingId=branding_id
    )["ManagedLoginBranding"].get("Settings", {})
    density = stored.get("categories", {}).get("global", {}).get("spacingDensity", "<absent>")
    assert density == "REGULAR", (
        f"the refused update changed the stored spacingDensity to {density!r}, expected 'REGULAR'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
