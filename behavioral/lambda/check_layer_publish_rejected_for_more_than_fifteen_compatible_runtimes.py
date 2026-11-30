"""layer-publish-rejected-for-more-than-fifteen-compatible-runtimes."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-publish-rejected-for-more-than-fifteen-compatible-runtimes"
GROUP = "layer-representation"
SERVICES = ["lambda"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CompatibleRuntimes holds at most 15 entries: 15 distinct runtimes publish, while a 16th is
    refused with the exact ValidationException message and creates no version.
    """
    lam = ctx.client("lambda")
    fifteen = ["nodejs22.x", "nodejs24.x", "python3.10", "python3.11", "python3.12", "python3.13",
               "python3.14", "java11", "java17", "java21", "java25", "ruby3.3", "ruby3.4", "dotnet8",
               "provided.al2023"]
    assert len(set(fifteen)) == 15, f"the control list must be 15 distinct runtimes; got {fifteen!r}"
    name = _layer_name(ctx)
    archive = _zip({"a.txt": "runtimes\n"})
    ok = lam.publish_layer_version(LayerName=name, Content={"ZipFile": archive}, CompatibleRuntimes=fifteen)
    assert ok.get("CompatibleRuntimes") == fifteen, (
        f"15 runtimes must publish and round-trip; got {ok.get('CompatibleRuntimes')!r}"
    )
    sixteen = fifteen + ["provided.al2"]
    code, msg = _error(lambda: lam.publish_layer_version(
        LayerName=name, Content={"ZipFile": archive}, CompatibleRuntimes=sixteen))
    assert code == "ValidationException", f"16 runtimes must be refused with ValidationException; got {code!r}"
    expected = (
        f"1 validation error detected: Value '[{', '.join(sixteen)}]' at 'compatibleRuntimes' failed to "
        "satisfy constraint: Member must have length less than or equal to 15"
    )
    assert msg == expected, f"expected the exact ValidationException message {expected!r}, got {msg!r}"
    assert _versions(lam, name) == [1], f"the refused publish must create no version; got {_versions(lam, name)!r}"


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


def _versions(lam, name, **kwargs):
    """Every version number ListLayerVersions reports for *name*, in the order it reports them."""
    out = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name, **kwargs):
        out += [lv["Version"] for lv in page.get("LayerVersions") or []]
    return out

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
