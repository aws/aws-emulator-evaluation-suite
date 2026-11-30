"""delete-layer-version-malformed-layer-name-rejected."""
from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-layer-version-malformed-layer-name-rejected"
GROUP = "layers"
SERVICES = ["lambda"]

_NAME_PATTERN = (
    r"(arn:(aws[a-zA-Z-]*)?:lambda:(eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?-[a-z]+-\d{1}:\d{12}"
    r":layer:[a-zA-Z0-9-_]{1,140}|[a-zA-Z0-9-_]{1,140})"
)


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/name_rule_marker.py", "VALUE = 7\n")
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _versions(lam, layer: str) -> list[int]:
    found: list[int] = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer):
        found.extend(v["Version"] for v in page["LayerVersions"])
    return sorted(found)


def _remove(lam, layer: str, version: int):
    def undo() -> None:
        # Deleting a version that is already gone succeeds, so there is no not-found to absorb.
        lam.delete_layer_version(LayerName=layer, VersionNumber=version)

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteLayerVersion refuses a LayerName with a character outside the name alphabet and
    deletes nothing, while the same version named by its plain name or its ARN is deleted.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-lname-")
    archive = _archive()

    v1 = lam.publish_layer_version(LayerName=layer, Content={"ZipFile": archive})
    ctx.on_cleanup(_remove(lam, layer, v1["Version"]))
    v2 = lam.publish_layer_version(LayerName=layer, Content={"ZipFile": archive})
    ctx.on_cleanup(_remove(lam, layer, v2["Version"]))
    assert (v1["Version"], v2["Version"]) == (1, 2), (
        f"two publishes gave versions {(v1['Version'], v2['Version'])!r}"
    )

    for bad in (f"{layer}.", f"{layer}!"):
        got = _refusal(lambda b=bad: lam.delete_layer_version(LayerName=b, VersionNumber=1))
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{bad}' at 'layerName' failed to satisfy "
            f"constraint: Member must satisfy regular expression pattern: {_NAME_PATTERN}",
        )
        assert got == want, f"layer name {bad!r}: expected {want!r}, got {got!r}"
    assert _versions(lam, layer) == [1, 2], (
        f"after the refused deletes ListLayerVersions shows {_versions(lam, layer)!r}"
    )

    lam.delete_layer_version(LayerName=layer, VersionNumber=1)
    lam.delete_layer_version(LayerName=v2["LayerArn"], VersionNumber=2)

    for version in (1, 2):
        got = _refusal(lambda n=version: lam.get_layer_version(LayerName=layer, VersionNumber=n))
        want = ("ResourceNotFoundException", "The resource you requested does not exist.")
        assert got == want, f"reading deleted version {version}: expected {want!r}, got {got!r}"
    assert _versions(lam, layer) == [], (
        f"after both deletes ListLayerVersions still shows {_versions(lam, layer)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
