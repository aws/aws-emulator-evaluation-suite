"""publish-layer-version-license-info-with-line-break-rejected."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-layer-version-license-info-with-line-break-rejected"
GROUP = "layer-metadata"
SERVICES = ["lambda"]


def _layer_archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("python/licence_marker.py", "MARK = 'layer content'\n")
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


def _versions(lam, layer: str) -> dict:
    """Every version of ``layer`` mapped to the LicenseInfo its listing carries."""
    found = {}
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer):
        for item in page["LayerVersions"]:
            found[item["Version"]] = item.get("LicenseInfo")
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PublishLayerVersion refuses a LicenseInfo holding a line break without using up a version
    number, and keeps one-line licence values, the SPDX expression neighbour included, verbatim.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-lic-")
    archive = _layer_archive()

    def publish(licence: str) -> dict:
        return lam.publish_layer_version(
            LayerName=layer,
            Description="sim2real licence text layer",
            Content={"ZipFile": archive},
            LicenseInfo=licence,
        )

    def removal(number: int):
        return _teardown(
            lambda: lam.delete_layer_version(LayerName=layer, VersionNumber=number),
            "ResourceNotFoundException",
        )

    # The first two version numbers are removed whatever this run publishes under them.
    ctx.on_cleanup(removal(1))
    ctx.on_cleanup(removal(2))

    first = publish("MIT")
    assert first["Version"] == 1, f"the first publish of a new layer got version {first['Version']!r}"
    assert first["LicenseInfo"] == "MIT", f"the first publish echoed {first.get('LicenseInfo')!r}"

    multi_line = "MIT\nApache-2.0"
    got = _refusal(lambda: publish(multi_line))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{multi_line}' at 'licenseInfo' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: .*",
    )
    assert got == expected, f"a two-line LicenseInfo answered {got!r}, expected {expected!r}"

    one_line = "MIT OR Apache-2.0"
    second = publish(one_line)
    assert second["Version"] == 2, (
        f"the publish after the refusal got version {second['Version']!r}; the refusal must not "
        "consume a version number"
    )

    listed = _versions(lam, layer)
    assert listed == {1: "MIT", 2: one_line}, f"ListLayerVersions shows {listed!r}"
    stored = lam.get_layer_version(LayerName=layer, VersionNumber=2)["LicenseInfo"]
    assert stored == one_line, f"GetLayerVersion returned LicenseInfo {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
