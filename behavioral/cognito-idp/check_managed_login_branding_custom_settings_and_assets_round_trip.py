"""managed-login-branding-custom-settings-and-assets-round-trip."""
from __future__ import annotations

import base64
import re
import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-login-branding-custom-settings-and-assets-round-trip"
GROUP = "round-trip"
SERVICES = ["cognito-idp"]

# A style id is a version-4 UUID.
_BRANDING_ID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)

_SETTINGS = {
    "components": {
        "pageBackground": {
            "image": {"enabled": False},
            "lightMode": {"color": "e6f0faff"},
            "darkMode": {"color": "101820ff"},
        },
    },
    "categories": {
        "global": {"colorSchemeMode": "DARK"},
    },
}

_SVG = (
    b'<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8" viewBox="0 0 8 8">'
    b'<rect width="8" height="8" fill="#3366cc"/></svg>'
)


def _png(rgb: tuple[int, int, int]) -> bytes:
    """A valid 1x1 truecolor PNG of one pixel."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    raw = b"\x00" + bytes(rgb)
    return (
        b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def _leaves(doc, prefix=()):
    """Every (path, scalar) pair of a nested settings document."""
    if isinstance(doc, dict):
        for key, value in doc.items():
            yield from _leaves(value, prefix + (key,))
    else:
        yield prefix, doc


def _at(doc, path):
    for key in path:
        if not isinstance(doc, dict) or key not in doc:
            return "<absent>"
        doc = doc[key]
    return doc


def _raw(value) -> bytes:
    """Asset bytes as sent: boto3 returns blobs decoded, a JSON reader may hand base64 text."""
    return value if isinstance(value, bytes) else base64.b64decode(value)


def _gone(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the read to be refused, but it succeeded: {result!r}")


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
    """A style created with its own Settings and Assets describes back every setting it was given
    and each image byte for byte, by id and by app client; after its delete the id is not found.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managed-login-brandingeditor.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mlb-rt-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": "managed-login-branding-round-trip"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-mlb-rt-app-")
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    sent = {
        ("PAGE_BACKGROUND", "LIGHT"): ("SVG", _SVG),
        ("FORM_LOGO", "DARK"): ("PNG", _png((51, 102, 204))),
    }
    assets = [
        {"Category": cat, "ColorMode": mode, "Extension": ext, "Bytes": data}
        for (cat, mode), (ext, data) in sent.items()
    ]
    created = idp.create_managed_login_branding(
        UserPoolId=pool_id, ClientId=client_id, Settings=_SETTINGS, Assets=assets
    )["ManagedLoginBranding"]
    branding_id = created["ManagedLoginBrandingId"]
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

    by_id = idp.describe_managed_login_branding(
        UserPoolId=pool_id, ManagedLoginBrandingId=branding_id
    )["ManagedLoginBranding"]
    by_client = idp.describe_managed_login_branding_by_client(
        UserPoolId=pool_id, ClientId=client_id
    )["ManagedLoginBranding"]

    for label, style in (("by id", by_id), ("by client", by_client)):
        assert style["ManagedLoginBrandingId"] == branding_id, (
            f"describe {label} named a different style id (length {len(style['ManagedLoginBrandingId'])})"
        )
        assert style["UserPoolId"] == pool_id, f"describe {label} names another pool"
        assert style.get("UseCognitoProvidedValues") is False, (
            f"describe {label}: UseCognitoProvidedValues={style.get('UseCognitoProvidedValues')!r}, "
            "expected False for a style given its own settings"
        )
        settings = style.get("Settings", {})
        for path, value in _leaves(_SETTINGS):
            got = _at(settings, path)
            assert got == value, (
                f"describe {label}: Settings {'.'.join(path)} is {got!r}, the create set {value!r}"
            )
        back = {
            (a["Category"], a["ColorMode"]): (a["Extension"], _raw(a["Bytes"]))
            for a in style.get("Assets", [])
        }
        assert set(back) == set(sent), (
            f"describe {label}: assets {sorted(back)!r}, expected exactly {sorted(sent)!r}"
        )
        for key, (ext, data) in sent.items():
            got_ext, got_bytes = back[key]
            assert got_ext == ext, f"describe {label}: {key} extension {got_ext!r}, sent {ext!r}"
            assert got_bytes == data, (
                f"describe {label}: {key} came back as {len(got_bytes)} bytes, not the {len(data)} sent"
            )

    idp.delete_managed_login_branding(UserPoolId=pool_id, ManagedLoginBrandingId=branding_id)
    got = _gone(
        lambda: idp.describe_managed_login_branding(
            UserPoolId=pool_id, ManagedLoginBrandingId=branding_id
        )
    )
    expected = ("ResourceNotFoundException", "ManagedLoginBranding does not exist.")
    assert got == expected, f"describe after delete: expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
