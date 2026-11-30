"""delete-layer-version-name-over-140-characters-rejected."""
from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-layer-version-name-over-140-characters-rejected"
GROUP = "layers"
SERVICES = ["lambda"]


def _layer_zip() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("python/boundary_marker.py", "MARKER = 'layer-content'\n")
    return raw.getvalue()


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: a failed undo raises unless its code is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; raises when it is not refused."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteLayerVersion takes a layer name of exactly 140 characters and removes that version,
    but refuses a 141-character LayerName against its name pattern, leaving the version readable.
    """
    lam = ctx.client("lambda")
    base = ctx.unique_name("sim2real-behav-layer-")
    name = (base + "-" + "n" * 140)[:140]
    assert len(name) == 140, f"layer name built to {len(name)} characters"

    published = lam.publish_layer_version(
        LayerName=name, Description="sim2real boundary layer",
        Content={"ZipFile": _layer_zip()}, CompatibleRuntimes=["python3.13"],
    )
    version = published["Version"]
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_layer_version(LayerName=name, VersionNumber=version),
        "ResourceNotFoundException",
    ))
    assert published["LayerVersionArn"].endswith(f":layer:{name}:{version}"), (
        f"the published version ARN {published['LayerVersionArn']!r} does not name the layer"
    )

    over = name + "n"
    got = _refusal(lambda: lam.delete_layer_version(LayerName=over, VersionNumber=version))
    # The bound is enforced through the name pattern's {1,140} repetition.
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'layerName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        r"(arn:(aws[a-zA-Z-]*)?:lambda:(eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?-[a-z]+-\d{1}:"
        r"\d{12}:layer:[a-zA-Z0-9-_]{1,140}|[a-zA-Z0-9-_]{1,140})",
    ), f"a 141-character LayerName drew {got!r}"

    still = lam.get_layer_version(LayerName=name, VersionNumber=version)
    assert still["LayerVersionArn"] == published["LayerVersionArn"], (
        f"after the refusal the version reads back as {still['LayerVersionArn']!r}"
    )

    lam.delete_layer_version(LayerName=name, VersionNumber=version)
    gone = _refusal(lambda: lam.get_layer_version(LayerName=name, VersionNumber=version))
    assert gone == (
        "ResourceNotFoundException", "The resource you requested does not exist."
    ), f"reading the deleted layer version answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
