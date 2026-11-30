"""publish-layer-version-unknown-compatible-runtime-rejected."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-layer-version-unknown-compatible-runtime-rejected"
GROUP = "layers"
SERVICES = ["lambda"]

_KNOWN = "nodejs22.x"
_UNKNOWN = "nodejs23.x"


def _layer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("nodejs/node_modules/greeting/index.js", "module.exports = () => 'hi';\n")
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _versions(lam, layer: str) -> list[int]:
    found: list[int] = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer):
        found.extend(v["Version"] for v in page["LayerVersions"])
    return sorted(found)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PublishLayerVersion refuses a compatible runtime outside the runtime enum and publishes
    nothing, while the same layer published with a listed Node.js runtime becomes version 1.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-layer-rt-")
    content = {"ZipFile": _layer_zip()}

    first = lam.publish_layer_version(
        LayerName=layer, Content=content, CompatibleRuntimes=[_KNOWN],
        Description="sim2real compatible runtime control",
    )
    ctx.on_cleanup(_teardown(
        lambda v=first["Version"]: lam.delete_layer_version(LayerName=layer, VersionNumber=v),
        "ResourceNotFoundException"))
    assert first["Version"] == 1, f"the first publish became version {first['Version']!r}"
    read = lam.get_layer_version(LayerName=layer, VersionNumber=first["Version"])
    assert read["CompatibleRuntimes"] == [_KNOWN], (
        f"version 1 reads back runtimes {read['CompatibleRuntimes']!r}, sent {[_KNOWN]!r}"
    )

    try:
        stray = lam.publish_layer_version(
            LayerName=layer, Content=content, CompatibleRuntimes=[_UNKNOWN],
            Description="sim2real compatible runtime control",
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(
            lambda v=stray["Version"]: lam.delete_layer_version(LayerName=layer, VersionNumber=v),
            "ResourceNotFoundException"))
        raise AssertionError(f"runtime {_UNKNOWN!r} was accepted as version {stray['Version']!r}")
    # The enum listing is unordered and grows with each new runtime: pin the stable head
    # exactly and grade the listing as a set.
    code, message = got
    head, sep, tail = message.partition("enum value set: [")
    expected_head = (
        f"1 validation error detected: Value '[{_UNKNOWN}]' at 'compatibleRuntimes' failed to "
        "satisfy constraint: Member must satisfy "
    )
    assert (code, head, sep) == ("ValidationException", expected_head, "enum value set: ["), (
        f"runtime {_UNKNOWN!r} answered {got!r}"
    )
    assert tail.endswith("]"), f"the enum listing is not bracketed: {message!r}"
    listed = {v.strip() for v in tail[:-1].split(",")}
    assert _KNOWN in listed and _UNKNOWN not in listed, (
        f"the refusal lists runtimes {sorted(listed)!r}; expected {_KNOWN!r} in, {_UNKNOWN!r} out"
    )

    published = _versions(lam, layer)
    assert published == [1], f"after the refusal the layer lists versions {published!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
