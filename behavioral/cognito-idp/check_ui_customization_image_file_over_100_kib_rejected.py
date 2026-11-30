"""ui-customization-image-file-over-100-kib-rejected."""
from __future__ import annotations

import hashlib
import struct
import time
import urllib.request
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ui-customization-image-file-over-100-kib-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]

_IMAGE_LIMIT = 102400
_TOO_LARGE = "The image must be less than 100KB."


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def _png_of_size(total: int, fill: int) -> bytes:
    """A 1x1 RGBA PNG padded to exactly ``total`` bytes with a private ancillary chunk."""
    head = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
    pixels = _chunk(b"IDAT", zlib.compress(b"\x00\x10\x20\x30\xff"))
    tail = _chunk(b"IEND", b"")
    pad_len = total - len(head) - len(pixels) - len(tail) - 12
    assert pad_len >= 0, f"cannot pad a PNG to {total} bytes"
    image = head + _chunk(b"prVt", bytes([fill]) * pad_len) + pixels + tail
    assert len(image) == total, f"built a {len(image)}-byte image, wanted {total}"
    return image


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, want_s: float, floor_s: float = 10.0) -> float:
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(floor_s, min(want_s, left - 30.0))


def _wait_domain_active(ctx, idp, domain: str) -> None:
    deadline = time.monotonic() + _wait_budget(ctx, 180.0)
    status = None
    while time.monotonic() < deadline:
        status = idp.describe_user_pool_domain(Domain=domain)["DomainDescription"].get("Status")
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"the pool's prefix domain did not become ACTIVE; last status {status!r}")


def _served_digest(ctx, url: str) -> str:
    """SHA-256 of what ``url`` serves, retried while the asset is not yet served."""
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    last = None
    while True:
        target, headers = ctx.endpoint_route(url)
        try:
            with urllib.request.urlopen(urllib.request.Request(target, headers=headers), timeout=15) as resp:
                return hashlib.sha256(resp.read()).hexdigest()
        except OSError as exc:
            last = exc
        if time.monotonic() > deadline:
            raise AssertionError(f"the logo URL was never served: {last!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """SetUICustomization takes a logo of exactly 100 KiB and serves those bytes, and refuses one
    byte more with InvalidParameterException, leaving the stored logo and its URL as they were.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/hosted-ui-classic-branding.html
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-logo-"),
        UserPoolTags={"sim2real": "ui-logo-limit"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-logo-app-")
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    domain = ctx.unique_name("sim2real-behav-logo").lower().replace("_", "-")
    idp.create_user_pool_domain(Domain=domain, UserPoolId=pool_id)
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_domain(Domain=domain, UserPoolId=pool_id),
        "ResourceNotFoundException",
    ))
    _wait_domain_active(ctx, idp, domain)

    at_limit = _png_of_size(_IMAGE_LIMIT, 0x41)
    over_limit = _png_of_size(_IMAGE_LIMIT + 1, 0x42)

    idp.set_ui_customization(UserPoolId=pool_id, ClientId=client_id, ImageFile=at_limit)
    stored = idp.get_ui_customization(UserPoolId=pool_id, ClientId=client_id)["UICustomization"]
    image_url = stored.get("ImageUrl")
    assert image_url, f"no ImageUrl after storing a {_IMAGE_LIMIT}-byte logo: {sorted(stored)!r}"

    got = _refusal(lambda: idp.set_ui_customization(
        UserPoolId=pool_id, ClientId=client_id, ImageFile=over_limit))
    assert got == ("InvalidParameterException", _TOO_LARGE), (
        f"a {_IMAGE_LIMIT + 1}-byte logo was answered with {got!r}"
    )

    after = idp.get_ui_customization(UserPoolId=pool_id, ClientId=client_id)["UICustomization"]
    assert after.get("ImageUrl") == image_url, (
        f"the refused upload moved the logo URL from {image_url!r} to {after.get('ImageUrl')!r}"
    )

    served = _served_digest(ctx, image_url)
    assert served == hashlib.sha256(at_limit).hexdigest(), (
        f"the logo URL serves bytes with digest {served!r}, not the {_IMAGE_LIMIT}-byte logo stored"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
