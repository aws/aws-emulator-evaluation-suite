"""layer-declared-options-round-trip-through-every-read."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-declared-options-round-trip-through-every-read"
GROUP = "layer-representation"
SERVICES = ["lambda"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every declared publish option (Description, LicenseInfo, CompatibleRuntimes in order,
    CompatibleArchitectures) reads back unchanged from Publish, Get, GetByArn, ListLayerVersions and
    ListLayers' LatestMatchingVersion.
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)
    declared = {"Description": "layer under test", "LicenseInfo": "MIT",
                "CompatibleRuntimes": ["python3.12", "nodejs22.x"], "CompatibleArchitectures": ["arm64"]}
    pub = lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({"a.txt": "opts\n"})},
                                    **declared)
    views = {
        "publish": pub,
        "get": lam.get_layer_version(LayerName=name, VersionNumber=1),
        "get-by-arn": lam.get_layer_version_by_arn(Arn=pub["LayerVersionArn"]),
        "list-versions": lam.list_layer_versions(LayerName=name)["LayerVersions"][0],
    }
    found = _find_layer(lam, name)
    assert len(found) == 1, f"ListLayers must report the layer once; got {len(found)} entries"
    views["list-layers"] = found[0]["LatestMatchingVersion"]
    for label, view in views.items():
        seen = {k: view.get(k) for k in declared}
        assert seen == declared, f"{label}: declared options must round-trip as {declared!r}; got {seen!r}"


# ===== helpers =====


def _zip(files):
    """A deflated zip of {name: text}, built in-process."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn, what):
    """Run one teardown step: an already-absent resource is done, any other failure raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code == a or code.endswith(a) for a in _ABSENT_CODES):
            return
        raise RuntimeError(f"teardown of {what} failed: {exc}") from exc


def _layer_name(ctx):
    """A unique layer name whose every version is deleted at cleanup.

    Registered before the first publish, so a publish that succeeds and a later assertion that fails
    still leave nothing behind. Lists versions afresh at cleanup time: the check may have published
    or deleted versions since.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-scn-lyr-")

    def _drop():
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
            for lv in page.get("LayerVersions") or []:
                _swallow(lambda v=lv["Version"]: lam.delete_layer_version(
                    LayerName=name, VersionNumber=v), f"layer {name}:{lv['Version']}")

    ctx.on_cleanup(lambda: _swallow(_drop, f"layer {name}"))
    return name


def _find_layer(lam, name, **kwargs):
    """The ListLayers entries for *name*, following NextMarker."""
    out = []
    for page in lam.get_paginator("list_layers").paginate(**kwargs):
        out += [ly for ly in page.get("Layers") or [] if ly["LayerName"] == name]
    return out

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
