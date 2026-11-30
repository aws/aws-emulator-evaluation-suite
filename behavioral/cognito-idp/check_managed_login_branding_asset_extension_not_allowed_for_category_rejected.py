"""managed-login-branding-asset-extension-not-allowed-for-category-rejected."""
from __future__ import annotations

import re
import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-login-branding-asset-extension-not-allowed-for-category-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]

# A style id is a version-4 UUID.
_BRANDING_ID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)

_SETTINGS = {"categories": {"global": {"colorSchemeMode": "LIGHT"}}}


def _png() -> bytes:
    """A valid 1x1 grayscale PNG: square, as a favicon must be."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    header = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    pixels = zlib.compress(b"\x00\x80")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", pixels) + chunk(b"IEND", b"")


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
    """A PNG image under FAVICON_SVG, a category that takes only SVG, is refused and leaves the
    app client without a style; the same PNG under FORM_LOGO, which takes PNG, is kept.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managed-login-brandingeditor.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mlb-ext-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": "managed-login-branding-asset-extension"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-mlb-ext-app-")
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    image = _png()

    def asset(category: str) -> dict:
        return {"Category": category, "ColorMode": "LIGHT", "Extension": "PNG", "Bytes": image}

    expected = (
        "InvalidParameterException",
        "Invalid assets provided. Validation errors: [{category: FAVICON_SVG, extension: PNG, "
        'colorMode: LIGHT, errorMessage: "FAVICON_SVG extension type must be one of [SVG]."}]',
    )
    got = _refusal(
        lambda: idp.create_managed_login_branding(
            UserPoolId=pool_id, ClientId=client_id, Settings=_SETTINGS,
            Assets=[asset("FAVICON_SVG")],
        )
    )
    assert got == expected, f"a PNG under FAVICON_SVG: expected {expected!r}, got {got!r}"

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
        UserPoolId=pool_id, ClientId=client_id, Settings=_SETTINGS, Assets=[asset("FORM_LOGO")]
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
    shapes = sorted((a["Category"], a["ColorMode"], a["Extension"]) for a in kept)
    assert shapes == [("FORM_LOGO", "LIGHT", "PNG")], (
        f"the accepted style holds assets {shapes!r}, expected the one FORM_LOGO/LIGHT/PNG"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
