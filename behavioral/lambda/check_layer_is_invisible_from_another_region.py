"""layer-is-invisible-from-another-region."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-is-invisible-from-another-region"
GROUP = "layer-versions"
SERVICES = ["lambda"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A layer is regional: it is absent from ListLayers in another region, and GetLayerVersion
    there is refused with ResourceNotFoundException, while it lists in its own region.
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)
    lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({"a.txt": "regional\n"})})
    assert len(_find_layer(lam, name)) == 1, "the layer must list in its own region"

    other = ctx.client("lambda", region=_other_region(ctx))
    assert _find_layer(other, name) == [], (
        f"a layer published in {ctx.region} must not list in {_other_region(ctx)}"
    )
    code, msg = _error(lambda: other.get_layer_version(LayerName=name, VersionNumber=1))
    assert code == "ResourceNotFoundException", (
        f"GetLayerVersion in another region must be refused with ResourceNotFoundException; got {code!r}"
    )
    assert msg == "The resource you requested does not exist.", (
        f"expected the exact ResourceNotFoundException message, got {msg!r}"
    )


def _zip(files):
    """A deflated zip of {name: text}, built in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _error(fn):
    """The (code, message) of the AWS error fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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


def _other_region(ctx):
    """A second commercial region, never the one the check runs in."""
    return "us-east-2" if ctx.region != "us-east-2" else "us-west-2"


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


def _find_layer(lam, name, **kwargs):
    """The ListLayers entries for *name*, following NextMarker."""
    out = []
    for page in lam.get_paginator("list_layers").paginate(**kwargs):
        out += [ly for ly in page.get("Layers") or [] if ly["LayerName"] == name]
    return out

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
