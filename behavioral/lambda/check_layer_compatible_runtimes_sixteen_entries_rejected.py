"""layer-compatible-runtimes-sixteen-entries-rejected."""
from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-compatible-runtimes-sixteen-entries-rejected"
GROUP = "layers"
SERVICES = ["lambda"]

# Sixteen distinct identifiers from the Runtime enum, all currently supported.
_RUNTIMES = [
    "dotnet10", "java11", "java11.al2023", "java17", "java17.al2023", "java21", "java25",
    "java8.al2", "java8.al2023", "nodejs22.x", "nodejs24.x", "nodejs26.x", "provided.al2023",
    "python3.11", "python3.12", "python3.13",
]


def _layer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/runtime_list_marker.py", "MARKER = 'compatible-runtimes'\n")
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _versions(lam, layer: str) -> list[int]:
    out: list[int] = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer):
        out.extend(v["Version"] for v in page["LayerVersions"])
    return sorted(out)


def _delete_version(lam, layer: str, version: int):
    def undo() -> None:
        # DeleteLayerVersion answers success for a version that is already gone.
        lam.delete_layer_version(LayerName=layer, VersionNumber=version)

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PublishLayerVersion caps CompatibleRuntimes at 15 entries: 16 is refused and publishes
    nothing, while 15 and an empty list each publish a version that reads back as sent.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-rtcap-")
    content = {"ZipFile": _layer_zip()}

    over = _RUNTIMES[:16]
    got = _refusal(
        lambda: lam.publish_layer_version(
            LayerName=layer, Content=content, CompatibleRuntimes=over
        )
    )
    want = (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join(over)}]' at 'compatibleRuntimes' "
        "failed to satisfy constraint: Member must have length less than or equal to 15",
    )
    assert got == want, f"16 compatible runtimes: expected {want!r}, got {got!r}"
    assert _versions(lam, layer) == [], (
        f"the refused publish left versions behind: {_versions(lam, layer)!r}"
    )

    at_limit = _RUNTIMES[:15]
    first = lam.publish_layer_version(
        LayerName=layer, Content=content, CompatibleRuntimes=at_limit
    )
    ctx.on_cleanup(_delete_version(lam, layer, first["Version"]))
    assert first["Version"] == 1, f"the first accepted publish was version {first['Version']!r}"

    empty = lam.publish_layer_version(LayerName=layer, Content=content, CompatibleRuntimes=[])
    ctx.on_cleanup(_delete_version(lam, layer, empty["Version"]))
    assert empty["Version"] == 2, f"the second accepted publish was version {empty['Version']!r}"

    read_full = lam.get_layer_version(LayerName=layer, VersionNumber=1)
    assert sorted(read_full.get("CompatibleRuntimes", [])) == sorted(at_limit), (
        f"version 1 read back runtimes {read_full.get('CompatibleRuntimes')!r}, sent {at_limit!r}"
    )
    read_empty = lam.get_layer_version(LayerName=layer, VersionNumber=2)
    assert read_empty.get("CompatibleRuntimes", []) == [], (
        f"version 2 was published with no runtimes, read back {read_empty.get('CompatibleRuntimes')!r}"
    )
    assert _versions(lam, layer) == [1, 2], (
        f"ListLayerVersions shows {_versions(lam, layer)!r}, expected the two accepted versions"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
