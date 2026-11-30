"""detect-protective-equipment-image-bytes-over-4-mib-rejected-too-large."""
from __future__ import annotations

import re
import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-protective-equipment-image-bytes-over-4-mib-rejected-too-large"
GROUP = "image-limits"
SERVICES = ["rekognition"]

#: Raw image bytes DetectProtectiveEquipment analyses; other image operations take up to 5 MiB.
_PPE_BYTES_LIMIT = 4 * 1024 * 1024
_BLOB_LIMIT = 5 * 1024 * 1024


def _chunk(kind: bytes, data: bytes) -> bytes:
    body = kind + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def _png_of_size(total: int) -> bytes:
    """A 128x128 grayscale PNG grown to exactly ``total`` bytes by one private ancillary chunk."""
    side = 128
    pixels = b"".join(bytes([0]) + bytes((3 * x + y) % 256 for x in range(side)) for y in range(side))
    head = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 0, 0, 0, 0))
    head += _chunk(b"IDAT", zlib.compress(pixels, 9))
    tail = _chunk(b"IEND", b"")
    filler = total - len(head) - len(tail) - 12
    assert filler >= 0, f"a {total}-byte PNG is smaller than its image data"
    image = head + _chunk(b"fiLl", b"\x00" * filler) + tail
    assert len(image) == total, f"built {len(image)} bytes, wanted {total}"
    return image


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DetectProtectiveEquipment analyses a PNG of exactly 4 MiB and refuses one byte more as too
    large, an image DetectFaces still analyses; past 5 MiB the request fails member validation.
    """
    rek = ctx.client("rekognition")

    at_limit = rek.detect_protective_equipment(Image={"Bytes": _png_of_size(_PPE_BYTES_LIMIT)})
    assert at_limit["Persons"] == [], f"a blank image at the limit reported {at_limit['Persons']!r}"
    version = at_limit["ProtectiveEquipmentModelVersion"]
    assert re.fullmatch(r"\d+\.\d+", version), f"the model version is {version!r}, not major.minor"

    over = _png_of_size(_PPE_BYTES_LIMIT + 1)
    got = _refusal(lambda: rek.detect_protective_equipment(Image={"Bytes": over}))
    assert got == ("ImageTooLargeException", "Image size is too large"), (
        f"one byte over the limit gave {got!r}"
    )

    faces = rek.detect_faces(Image={"Bytes": over})
    assert faces["FaceDetails"] == [], (
        f"DetectFaces on the same blank image reported {faces['FaceDetails']!r}"
    )

    past_blob = _png_of_size(_BLOB_LIMIT + 1)
    got = _refusal(lambda: rek.detect_protective_equipment(Image={"Bytes": past_blob}))
    assert got == ("ValidationException",
                   "1 validation error detected: Value at 'image.bytes' failed to satisfy "
                   f"constraint: Member must have length less than or equal to {_BLOB_LIMIT}"), (
        f"one byte past the 5 MiB member limit gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
