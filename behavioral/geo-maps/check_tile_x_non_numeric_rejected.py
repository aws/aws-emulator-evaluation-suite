"""tile-x-non-numeric-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tile-x-non-numeric-rejected"
GROUP = "overly-permissive"
SERVICES = ["geo-maps"]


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


def _read_varint(data: bytes, at: int) -> tuple[int, int]:
    """Decode one protobuf base-128 varint at ``at``; return it and the offset after it."""
    result = 0
    for shift in range(0, 64, 7):
        octet = data[at]
        at += 1
        result |= (octet & 0x7F) << shift
        if not octet & 0x80:
            return result, at
    raise AssertionError("varint longer than 10 bytes in the vector tile")


def _fields(data: bytes):
    """Yield (field number, wire type, value) for each field of one protobuf message."""
    at = 0
    while at < len(data):
        key, at = _read_varint(data, at)
        wire = key & 7
        if wire == 0:
            value, at = _read_varint(data, at)
        elif wire == 2:
            size, at = _read_varint(data, at)
            value, at = data[at : at + size], at + size
            assert len(value) == size, "length-delimited field runs past the end of the message"
        elif wire in (1, 5):
            width = 8 if wire == 1 else 4
            value, at = data[at : at + width], at + width
        else:
            raise AssertionError(f"unsupported protobuf wire type {wire}")
        yield key >> 3, wire, value


def _layers(tile: bytes) -> list[tuple[str, int, int]]:
    """(name, version, feature count) of each layer (tile field 3) of a Mapbox vector tile."""
    layers = []
    for number, wire, value in _fields(tile):
        assert (number, wire) == (3, 2), f"vector tile holds top-level field {number}/{wire}, not a layer"
        name, version, features = None, None, 0
        for inner, inner_wire, inner_value in _fields(value):
            if (inner, inner_wire) == (1, 2):
                name = inner_value.decode()
            elif (inner, inner_wire) == (15, 0):
                version = inner_value
            elif (inner, inner_wire) == (2, 2):
                features += 1
        layers.append((name, version, features))
    return layers


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetTile refuses an X with no digit for the \\d+ pattern and an X mixing digits and letters
    as not an integer, while the digit-only X of the same tile serves a vector tile of named,
    version-2 layers.
    """
    maps = ctx.client("geo-maps")
    tile = {"Tileset": "vector.basemap", "Z": "3", "Y": "2"}

    cases = (("b", "'X' must match regex \\d+"), ("2b", "'X' must be an integer."))
    for x, expected in cases:
        status, code, message, fields = _refusal(lambda v=x: maps.get_tile(X=v, **tile))
        assert (status, code) == (400, "ValidationException"), f"X {x!r}: got {status} {code!r}"
        assert message == expected, f"X {x!r}: expected message {expected!r}, got {message!r}"
        assert fields == [{"Name": "X", "Message": expected}], f"X {x!r}: FieldList {fields!r}"

    resp = maps.get_tile(X="2", **tile)
    assert resp["ContentType"] == "application/x-protobuf", f"X '2': ContentType {resp['ContentType']!r}"
    layers = _layers(resp["Blob"].read())
    names = [name for name, _, _ in layers]
    assert layers, "X '2' served a vector tile with no layers"
    assert all(names) and len(set(names)) == len(names), f"X '2' tile layer names {names!r}"
    assert all(version == 2 for _, version, _ in layers), f"X '2' tile layer versions {layers!r}"
    assert any(features for _, _, features in layers), f"X '2' tile has no features in any layer: {layers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
