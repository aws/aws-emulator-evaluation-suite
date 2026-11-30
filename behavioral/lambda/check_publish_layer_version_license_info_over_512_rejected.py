"""publish-layer-version-license-info-over-512-rejected."""
from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-layer-version-license-info-over-512-rejected"
GROUP = "layer-validation"
SERVICES = ["lambda"]


def _layer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/licensed_helper.py", "GREETING = 'hello from a layer'\n")
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the publish was expected to be refused but returned {got!r}")


def _drop_version(lam, layer: str, version: int):
    def undo() -> None:
        try:
            lam.delete_layer_version(LayerName=layer, VersionNumber=version)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _versions(lam, layer: str) -> list[int]:
    found = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer):
        found += [v["Version"] for v in page["LayerVersions"]]
    return sorted(found)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PublishLayerVersion stores a LicenseInfo of exactly 512 characters and an empty one, but
    refuses 513 with the length message and mints no version for it, so numbering stays dense.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-licinfo-")
    content = {"ZipFile": _layer_zip()}

    unit = "SPDX-License-Identifier: Apache-2.0; "
    at_limit = (unit * 14)[:512]
    assert len(at_limit) == 512, f"the boundary string has {len(at_limit)} characters"

    first = lam.publish_layer_version(LayerName=layer, Content=content, LicenseInfo=at_limit,
                                      Description="sim2real license bound")
    ctx.on_cleanup(_drop_version(lam, layer, first["Version"]))
    assert first["Version"] == 1, f"a new layer's first version was {first['Version']!r}"
    assert first.get("LicenseInfo") == at_limit, (
        f"publish echoed LicenseInfo of length {len(first.get('LicenseInfo') or '')}, expected 512"
    )

    over = at_limit + "x"
    code, message = _refusal(lambda: lam.publish_layer_version(
        LayerName=layer, Content=content, LicenseInfo=over))
    expected = (
        f"1 validation error detected: Value '{over}' at 'licenseInfo' failed to satisfy "
        "constraint: Member must have length less than or equal to 512"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a 513-character LicenseInfo gave {(code, message)!r}, expected ValidationException "
        f"{expected!r}"
    )

    second = lam.publish_layer_version(LayerName=layer, Content=content, LicenseInfo="")
    ctx.on_cleanup(_drop_version(lam, layer, second["Version"]))
    assert second["Version"] == 2, (
        f"the publish after the refused one minted version {second['Version']!r}, expected 2"
    )

    stored = lam.get_layer_version(LayerName=layer, VersionNumber=1)
    assert stored.get("LicenseInfo") == at_limit, (
        f"version 1 reads back LicenseInfo of length {len(stored.get('LicenseInfo') or '')}, "
        "expected the 512 characters published"
    )
    empty = lam.get_layer_version(LayerName=layer, VersionNumber=2)
    assert "LicenseInfo" not in empty, (
        f"version 2 was published with an empty LicenseInfo but reads {empty.get('LicenseInfo')!r}"
    )
    listed = _versions(lam, layer)
    assert listed == [1, 2], f"ListLayerVersions returned versions {listed!r}, expected [1, 2]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
