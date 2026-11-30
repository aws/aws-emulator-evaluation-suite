"""managed-login-branding-rejects-41-assets."""
from __future__ import annotations

import re
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-login-branding-rejects-41-assets"
GROUP = "limits"
SERVICES = ["cognito-idp"]

# A style id is a version-4 UUID.
_BRANDING_ID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)

_SETTINGS = {"categories": {"global": {"colorSchemeMode": "DYNAMIC"}}}
_SVG = (
    b'<svg xmlns="http://www.w3.org/2000/svg" width="4" height="4" viewBox="0 0 4 4">'
    b'<rect width="4" height="4" fill="#aa5500"/></svg>'
)
# Every category that takes an SVG image; FAVICON_ICO takes only ICO.
_CATEGORIES = [
    "FAVICON_SVG", "EMAIL_GRAPHIC", "SMS_GRAPHIC", "AUTH_APP_GRAPHIC", "PASSWORD_GRAPHIC",
    "PASSKEY_GRAPHIC", "PAGE_HEADER_LOGO", "PAGE_HEADER_BACKGROUND", "PAGE_FOOTER_LOGO",
    "PAGE_FOOTER_BACKGROUND", "PAGE_BACKGROUND", "FORM_BACKGROUND", "FORM_LOGO", "IDP_BUTTON_ICON",
]
_MODES = ["LIGHT", "DARK", "DYNAMIC"]


def _assets(count: int) -> list[dict]:
    """``count`` assets, each a distinct category and color mode pair."""
    pairs = [(c, m) for c in _CATEGORIES for m in _MODES]
    assert len(pairs) >= count, f"only {len(pairs)} distinct pairs for {count} assets"
    return [
        {"Category": c, "ColorMode": m, "Extension": "SVG", "Bytes": _SVG} for c, m in pairs[:count]
    ]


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
    """A style takes at most 40 assets: 41 distinct images are refused and leave no style, while
    the first 40 of them are accepted and all 40 describe back.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mlb-cap-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": "managed-login-branding-asset-cap"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-mlb-cap-app-")
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    over = _assets(41)
    code, message = _refusal(
        lambda: idp.create_managed_login_branding(
            UserPoolId=pool_id, ClientId=client_id, Settings=_SETTINGS, Assets=over
        )
    )
    # The message echoes the refused list between these two fixed parts; only they are graded.
    head = "1 validation error detected: Value '["
    tail = (
        "]' at 'assets' failed to satisfy constraint: "
        "Member must have length less than or equal to 40"
    )
    assert code == "InvalidParameterException", (
        f"41 assets: expected InvalidParameterException, got {code!r}"
    )
    assert message.startswith(head) and message.endswith(tail), (
        f"41 assets: expected a message starting {head!r} and ending {tail!r}, got {message!r}"
    )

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

    forty = _assets(40)
    branding_id = idp.create_managed_login_branding(
        UserPoolId=pool_id, ClientId=client_id, Settings=_SETTINGS, Assets=forty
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
    kept = idp.describe_managed_login_branding(
        UserPoolId=pool_id, ManagedLoginBrandingId=branding_id
    )["ManagedLoginBranding"]["Assets"]
    want = {(a["Category"], a["ColorMode"]) for a in forty}
    have = {(a["Category"], a["ColorMode"]) for a in kept}
    assert len(kept) == 40 and have == want, (
        f"the 40-asset style describes {len(kept)} assets; missing {sorted(want - have)!r}, "
        f"extra {sorted(have - want)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
