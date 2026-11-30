"""managed-login-branding-asset-bytes-over-one-million-rejected."""
from __future__ import annotations

import re
import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-login-branding-asset-bytes-over-one-million-rejected"
GROUP = "asset-size"
SERVICES = ["cognito-idp"]

BYTES_CEILING = 1_000_000
STYLE = {"categories": {"global": {"colorSchemeMode": "DARK"}}}
CLIENT_ID_FORM = re.compile(r"[\w+]{1,128}")
STYLE_ID_FORM = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}"
)


def _sized_png(total: int) -> bytes:
    """A 2x2 RGB PNG whose tEXt chunk pads the file to exactly ``total`` bytes."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    rows = b"".join(b"\x00" + bytes([40, 90, 160]) * 2 for _ in range(2))
    head = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
    pixels = chunk(b"IDAT", zlib.compress(rows))
    tail = chunk(b"IEND", b"")
    keyword = b"Comment\x00"
    filler = total - len(head) - len(pixels) - len(tail) - 12 - len(keyword)
    image = head + chunk(b"tEXt", keyword + b"p" * filler) + pixels + tail
    assert len(image) == total, f"built an image of {len(image)} bytes, wanted {total}"
    return image


def _refusal(call) -> tuple[str, str]:
    """(code, message) the call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(answer)!r}")


def _drop(remove, *gone: str):
    """Cleanup calling ``remove``; only the named not-found codes are swallowed."""

    def undo() -> None:
        try:
            remove()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateManagedLoginBranding refuses a 1,000,001-byte asset and stores a 1,000,000-byte one."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-mlbsize-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                         "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"the new pool id is not <region>_<suffix>: length {len(pool_id)}"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-mlbsize-app"
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop(
        lambda p=pool_id, c=client_id: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
        "ResourceNotFoundException"))
    assert CLIENT_ID_FORM.fullmatch(client_id), (
        f"the new app client id does not match [\\w+]{{1,128}}: length {len(client_id)}"
    )

    def background(image: bytes) -> list[dict]:
        return [{"Category": "PAGE_BACKGROUND", "ColorMode": "DARK", "Extension": "PNG",
                 "Bytes": image}]

    too_big = _sized_png(BYTES_CEILING + 1)
    refused = _refusal(lambda: idp.create_managed_login_branding(
        UserPoolId=pool_id, ClientId=client_id, Settings=STYLE, Assets=background(too_big)))
    expected = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'assets.1.member.bytes' failed to satisfy "
        "constraint: Member must have length less than or equal to 1000000",
    )
    assert refused == expected, f"an asset of 1,000,001 bytes was answered with {refused!r}"
    no_style = _refusal(lambda: idp.describe_managed_login_branding_by_client(
        UserPoolId=pool_id, ClientId=client_id))
    assert no_style[0] == "ResourceNotFoundException", (
        f"after the refused create the client's style read was answered with {no_style[0]!r}"
    )
    assert client_id in no_style[1] and no_style[1].endswith(" does not exist."), (
        "the not-found message neither names the client nor ends 'does not exist.': "
        f"{no_style[1].replace(client_id, '<client>')!r}"
    )

    at_ceiling = _sized_png(BYTES_CEILING)
    style_id = idp.create_managed_login_branding(
        UserPoolId=pool_id, ClientId=client_id, Settings=STYLE, Assets=background(at_ceiling)
    )["ManagedLoginBranding"]["ManagedLoginBrandingId"]
    ctx.on_cleanup(_drop(
        lambda p=pool_id, s=style_id: idp.delete_managed_login_branding(
            UserPoolId=p, ManagedLoginBrandingId=s),
        "ResourceNotFoundException"))
    assert STYLE_ID_FORM.fullmatch(style_id), (
        f"the new style id is not a version-4 UUID: length {len(style_id)}"
    )

    stored = idp.describe_managed_login_branding_by_client(
        UserPoolId=pool_id, ClientId=client_id
    )["ManagedLoginBranding"]
    assert stored["ManagedLoginBrandingId"] == style_id, (
        "the client's style is not the one the create returned"
    )
    kept = [(a["Category"], a["ColorMode"], a["Extension"], len(a["Bytes"]))
            for a in stored["Assets"]]
    assert kept == [("PAGE_BACKGROUND", "DARK", "PNG", BYTES_CEILING)], (
        f"the stored assets are {kept!r}"
    )
    assert stored["Assets"][0]["Bytes"] == at_ceiling, (
        "the stored 1,000,000-byte image differs from the one sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
