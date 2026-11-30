"""managed-login-branding-asset-extension-mismatching-image-rejected."""
from __future__ import annotations

import re
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-login-branding-asset-extension-mismatching-image-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]

# A style id is a version-4 UUID.
_BRANDING_ID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)

_SETTINGS = {"categories": {"global": {"colorSchemeMode": "DARK"}}}
_SVG = (
    b'<svg xmlns="http://www.w3.org/2000/svg" width="12" height="6" viewBox="0 0 12 6">'
    b'<path d="M0 0h12v6H0z" fill="#552288"/></svg>'
)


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
    """SVG image bytes declared as PNG under PAGE_FOOTER_LOGO, which takes either, are refused for
    the extension detected from the bytes; the same bytes declared SVG are accepted and kept.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managed-login-brandingeditor.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mlb-sniff-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": "managed-login-branding-detected-extension"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-mlb-sniff-app-")
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    def asset(extension: str) -> dict:
        return {
            "Category": "PAGE_FOOTER_LOGO", "ColorMode": "DARK", "Extension": extension, "Bytes": _SVG,
        }

    expected = (
        "InvalidParameterException",
        "Invalid assets provided. Validation errors: [{category: PAGE_FOOTER_LOGO, extension: PNG, "
        'colorMode: DARK, errorMessage: "Provided Extension does not match detected Extension. '
        'Detected extension: SVG; Provided extension: PNG"}]',
    )
    got = _refusal(
        lambda: idp.create_managed_login_branding(
            UserPoolId=pool_id, ClientId=client_id, Settings=_SETTINGS, Assets=[asset("PNG")]
        )
    )
    assert got == expected, f"SVG bytes declared PNG: expected {expected!r}, got {got!r}"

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

    branding_id = idp.create_managed_login_branding(
        UserPoolId=pool_id, ClientId=client_id, Settings=_SETTINGS, Assets=[asset("SVG")]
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
    kept = idp.describe_managed_login_branding_by_client(
        UserPoolId=pool_id, ClientId=client_id
    )["ManagedLoginBranding"]["Assets"]
    shapes = [(a["Category"], a["ColorMode"], a["Extension"]) for a in kept]
    assert shapes == [("PAGE_FOOTER_LOGO", "DARK", "SVG")], (
        f"the accepted style holds assets {shapes!r}, expected the one PAGE_FOOTER_LOGO/DARK/SVG"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
