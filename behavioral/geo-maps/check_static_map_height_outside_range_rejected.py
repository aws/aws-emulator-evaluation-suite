"""static-map-height-outside-range-rejected."""
from __future__ import annotations

import struct

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "static-map-height-outside-range-rejected"
GROUP = "overly-permissive"
SERVICES = ["geo-maps"]

VIEW = {"FileName": "map", "Width": 200, "Style": "Standard", "Center": "-122.335,47.608", "Zoom": 12.0}


def _refusal(fn):
    """Status, code, message and FieldList of the refusal ``fn`` raises; a success raises."""
    try:
        resp = fn()
    except ClientError as exc:
        err = exc.response
        return (
            err["ResponseMetadata"]["HTTPStatusCode"],
            err["Error"]["Code"],
            err["Error"].get("Message"),
            err.get("FieldList"),
        )
    raise AssertionError(f"expected a refusal, but the call returned {resp.get('ContentType')!r}")


def _png_size(blob: bytes) -> tuple[int, int]:
    """Width and height from a PNG's IHDR chunk."""
    assert blob[:8] == b"\x89PNG\r\n\x1a\n", f"image is not a PNG, leading bytes {blob[:8]!r}"
    return struct.unpack(">II", blob[16:24])


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetStaticMap renders an image at Height 64 and 1400 with exactly that pixel height, and
    refuses Height 63 and 1401 with a ValidationException naming the Height bound it broke.
    """
    # Client-side range checks would stop Height 63 before it is sent.
    maps = ctx.client("geo-maps", config=Config(parameter_validation=False))

    for height, bound in ((63, "less than 64"), (1401, "greater than 1400")):
        status, code, message, fields = _refusal(lambda h=height: maps.get_static_map(Height=h, **VIEW))
        expected = f"'Height' must not be {bound}"
        assert (status, code) == (400, "ValidationException"), f"Height {height}: got {status} {code!r}"
        assert message == expected, f"Height {height}: expected message {expected!r}, got {message!r}"
        assert fields == [{"Name": "Height", "Message": expected}], f"Height {height}: FieldList {fields!r}"

    for height in (64, 1400):
        resp = maps.get_static_map(Height=height, **VIEW)
        assert resp["ContentType"] == "image/png", f"Height {height}: ContentType {resp['ContentType']!r}"
        size = _png_size(resp["Blob"].read())
        assert size == (200, height), f"Height {height} at Width 200 rendered a {size[0]}x{size[1]} image"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
