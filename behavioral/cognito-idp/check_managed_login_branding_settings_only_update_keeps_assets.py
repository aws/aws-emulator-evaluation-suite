"""managed-login-branding-settings-only-update-keeps-assets."""
from __future__ import annotations

import re
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-login-branding-settings-only-update-keeps-assets"
GROUP = "side-effects"
SERVICES = ["cognito-idp"]

# A style id is a version-4 UUID.
_BRANDING_ID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)

_LOGO = (
    b'<svg xmlns="http://www.w3.org/2000/svg" width="20" height="10" viewBox="0 0 20 10">'
    b'<rect x="1" y="1" width="18" height="8" rx="2" fill="#0a7f5a"/></svg>'
)


def _settings(mode: str, color: str) -> dict:
    return {
        "categories": {"global": {"colorSchemeMode": mode}},
        "components": {"pageBackground": {"lightMode": {"color": color}}},
    }


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An update that sends only Settings changes those settings and keeps the style's images:
    the asset given at create still describes back byte for byte, and the old settings are gone.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managed-login-brandingeditor.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mlb-upd-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": "managed-login-branding-partial-update"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-mlb-upd-app-")
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    logo = {"Category": "PAGE_HEADER_LOGO", "ColorMode": "LIGHT", "Extension": "SVG", "Bytes": _LOGO}
    branding_id = idp.create_managed_login_branding(
        UserPoolId=pool_id, ClientId=client_id, Settings=_settings("LIGHT", "f0f0f0ff"), Assets=[logo]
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

    idp.update_managed_login_branding(
        UserPoolId=pool_id, ManagedLoginBrandingId=branding_id, Settings=_settings("DARK", "202830ff")
    )

    style = idp.describe_managed_login_branding_by_client(UserPoolId=pool_id, ClientId=client_id)[
        "ManagedLoginBranding"
    ]
    settings = style.get("Settings", {})
    mode = settings.get("categories", {}).get("global", {}).get("colorSchemeMode", "<absent>")
    color = (
        settings.get("components", {}).get("pageBackground", {}).get("lightMode", {})
        .get("color", "<absent>")
    )
    assert (mode, color) == ("DARK", "202830ff"), (
        f"after the update the style reads colorSchemeMode={mode!r}, page color={color!r}; "
        "expected the updated ('DARK', '202830ff')"
    )
    kept = [(a["Category"], a["ColorMode"], a["Extension"], a["Bytes"]) for a in style["Assets"]]
    assert kept == [("PAGE_HEADER_LOGO", "LIGHT", "SVG", _LOGO)], (
        "a Settings-only update should keep the create's one asset unchanged, got "
        f"{[(c, m, e, len(b)) for c, m, e, b in kept]!r} (bytes shown as lengths)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
