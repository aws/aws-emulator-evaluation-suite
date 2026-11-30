"""layer-omitted-options-stay-absent-from-list-and-description-defaults-empty."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-omitted-options-stay-absent-from-list-and-description-defaults-empty"
GROUP = "layer-representation"
SERVICES = ["lambda"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bare publish reports Description '' in Publish/GetLayerVersion with runtimes, architectures
    and license absent; its ListLayerVersions entry carries only CreatedDate, LayerVersionArn, Version.
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)
    pub = lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({"a.txt": "bare\n"})})
    got = lam.get_layer_version(LayerName=name, VersionNumber=1)
    for label, resp in (("publish", pub), ("get", got)):
        assert resp.get("Description") == "", (
            f"{label}: an omitted Description must default to '' and be present; got "
            f"{resp.get('Description', '<absent>')!r}"
        )
        filled = [k for k in ("CompatibleRuntimes", "CompatibleArchitectures", "LicenseInfo") if k in resp]
        assert filled == [], f"{label}: omitted options must stay absent; found {filled!r}"
    entries = lam.list_layer_versions(LayerName=name)["LayerVersions"]
    assert len(entries) == 1, f"one version was published; ListLayerVersions reports {len(entries)}"
    keys = sorted(entries[0])
    assert keys == ["CreatedDate", "LayerVersionArn", "Version"], (
        f"a bare version's ListLayerVersions entry must carry exactly CreatedDate, LayerVersionArn, "
        f"Version; it carries {keys!r}"
    )


def _zip(files):
    """A deflated zip of {name: text}, built in memory."""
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

    Registered before the first publish; versions are listed afresh at cleanup time.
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

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
