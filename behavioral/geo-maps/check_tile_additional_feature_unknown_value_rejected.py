"""tile-additional-feature-unknown-value-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tile-additional-feature-unknown-value-rejected"
GROUP = "overly-permissive"
SERVICES = ["geo-maps"]

# A zoom-10 tile over mountainous terrain, where contour lines are drawn.
TILE = {"Tileset": "vector.basemap", "Z": "10", "X": "165", "Y": "360"}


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


def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, pos
        shift += 7


def _layer_names(tile: bytes) -> list[str]:
    """Names of the layers (field 3, each with its name in field 1) of a Mapbox vector tile."""
    names, pos = [], 0
    while pos < len(tile):
        key, pos = _varint(tile, pos)
        assert key & 7 == 2, f"vector tile has a non-message top-level field, key {key}"
        size, pos = _varint(tile, pos)
        layer, pos = tile[pos : pos + size], pos + size
        if key >> 3 == 3:
            inner_key, inner = _varint(layer, 0)
            assert inner_key == 0x0A, f"layer does not open with its name, key {inner_key}"
            name_len, inner = _varint(layer, inner)
            names.append(layer[inner : inner + name_len].decode())
    return names


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetTile refuses an AdditionalFeatures value outside its enum, naming the offending index,
    while the legal value ContourLines serves the same tile with a contours layer it lacks without it.
    """
    maps = ctx.client("geo-maps")

    for features, index in ((["Contours"], 0), (["Transit", "Contours"], 1)):
        status, code, message, fields = _refusal(lambda f=features: maps.get_tile(AdditionalFeatures=f, **TILE))
        expected = f"'AdditionalFeatures[{index}]' must contain an enumerated value from TileAdditionalFeature"
        assert (status, code) == (400, "ValidationException"), f"{features!r}: got {status} {code!r}"
        assert message == expected, f"{features!r}: expected message {expected!r}, got {message!r}"
        assert fields == [{"Name": f"AdditionalFeatures[{index}]", "Message": expected}], (
            f"{features!r}: FieldList {fields!r}"
        )

    plain = _layer_names(maps.get_tile(**TILE)["Blob"].read())
    resp = maps.get_tile(AdditionalFeatures=["ContourLines"], **TILE)
    assert resp["ContentType"] == "application/x-protobuf", f"ContentType {resp['ContentType']!r}"
    names = _layer_names(resp["Blob"].read())
    assert names and all(names), f"ContourLines tile decoded to layer names {names!r}"
    assert len(set(names)) == len(names), f"vector tile repeats a layer name: {names!r}"
    assert "contours" not in plain, f"tile without AdditionalFeatures already has a contours layer: {plain!r}"
    assert "contours" in names, f"ContourLines tile has no contours layer: {names!r} (without it: {plain!r})"
    assert set(plain) <= set(names), f"ContourLines tile drops layers {sorted(set(plain) - set(names))!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
