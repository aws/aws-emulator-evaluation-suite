"""list-layer-versions-rejects-max-items-above-fifty."""
from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-layer-versions-rejects-max-items-above-fifty'
GROUP = 'layers'
SERVICES = ['lambda']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _layer_zip(revision: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/shared_constants.py", f"REVISION = {revision}\n")
    return buf.getvalue()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLayerVersions pages at most 50 versions per call: MaxItems 51 is refused, while 50
    returns every version and 1 pages through both versions by marker.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-pagesz-")

    published = []
    for revision in (1, 2):
        out = lam.publish_layer_version(
            LayerName=layer, Description=f"sim2real revision {revision}",
            Content={"ZipFile": _layer_zip(revision)}, CompatibleRuntimes=["python3.13"],
        )
        number = out["Version"]
        ctx.on_cleanup(_teardown(
            lambda n=number: lam.delete_layer_version(LayerName=layer, VersionNumber=n),
            "ResourceNotFoundException",
        ))
        published.append(number)

    code, message = _error(lambda: lam.list_layer_versions(LayerName=layer, MaxItems=51))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value '51' at 'maxItems' failed to satisfy constraint: "
        "Member must have value less than or equal to 50",
    ), f"MaxItems 51 was refused with {code!r}: {message!r}"

    full = lam.list_layer_versions(LayerName=layer, MaxItems=50)
    numbers = [v["Version"] for v in full["LayerVersions"]]
    assert sorted(numbers) == sorted(published), (
        f"MaxItems 50 listed versions {numbers!r}, expected {published!r}"
    )
    assert "NextMarker" not in full, "a listing holding every version still returned a marker"

    first = lam.list_layer_versions(LayerName=layer, MaxItems=1)
    page_one = [v["Version"] for v in first["LayerVersions"]]
    assert len(page_one) == 1, f"MaxItems 1 returned versions {page_one!r}"
    assert first.get("NextMarker"), "a one-item page of two versions returned no NextMarker"
    rest = lam.list_layer_versions(LayerName=layer, MaxItems=1, Marker=first["NextMarker"])
    page_two = [v["Version"] for v in rest["LayerVersions"]]
    assert sorted(page_one + page_two) == sorted(published), (
        f"the two one-item pages listed {page_one!r} and {page_two!r}, expected {published!r}"
    )
    assert "NextMarker" not in rest, "the last page of two versions still returned a marker"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
