"""static-map-bounded-positions-over-length-rejected."""
from __future__ import annotations

import struct

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "static-map-bounded-positions-over-length-rejected"
GROUP = "overly-permissive"
SERVICES = ["geo-maps"]

LIMIT = 5000


def _coordinate_list(length: int) -> str:
    """A comma-separated longitude,latitude list around Seattle of exactly ``length`` characters."""
    pairs: list[str] = []
    n = 0
    while True:
        pair = f"-122.{300000 + n * 7:06d},47.{600000 + n * 3:06d}"
        if len(",".join(pairs + [pair])) > length:
            break
        pairs.append(pair)
        n += 1
    text = ",".join(pairs)
    # Lengthen the final latitude's fraction (up to 14 digits are legal) to hit the size exactly.
    padding = length - len(text)
    assert padding <= 8, f"cannot pad the list to {length} characters"
    return text + "5" * padding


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


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetStaticMap renders BoundedPositions of exactly 5000 characters as a PNG of the requested
    size, and refuses 5001 characters with a ValidationException naming the length limit.
    """
    maps = ctx.client("geo-maps")
    frame = {"FileName": "map", "Width": 320, "Height": 240, "Style": "Standard"}
    at_limit = _coordinate_list(LIMIT)
    over_limit = _coordinate_list(LIMIT + 1)
    assert (len(at_limit), len(over_limit)) == (LIMIT, LIMIT + 1), "coordinate lists built at the wrong size"

    status, code, message, fields = _refusal(
        lambda: maps.get_static_map(BoundedPositions=over_limit, **frame)
    )
    expected = f"'BoundedPositions' must have length at most {LIMIT}"
    assert (status, code) == (400, "ValidationException"), f"{LIMIT + 1} characters: got {status} {code!r}"
    assert message == expected, f"expected message {expected!r}, got {message!r}"
    assert fields == [{"Name": "BoundedPositions", "Message": expected}], f"FieldList {fields!r}"

    resp = maps.get_static_map(BoundedPositions=at_limit, **frame)
    assert resp["ContentType"] == "image/png", f"ContentType {resp['ContentType']!r}"
    blob = resp["Blob"].read()
    assert blob[:8] == b"\x89PNG\r\n\x1a\n", f"image is not a PNG, leading bytes {blob[:8]!r}"
    size = struct.unpack(">II", blob[16:24])
    assert size == (320, 240), f"a 320x240 request with {LIMIT} characters rendered {size[0]}x{size[1]}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
