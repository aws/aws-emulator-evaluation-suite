"""layer-get-by-arn-rejected-for-an-unversioned-layer-arn."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-get-by-arn-rejected-for-an-unversioned-layer-arn"
GROUP = "layer-versions"
SERVICES = ["lambda"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetLayerVersionByArn refuses the bare layer ARN with a pattern ValidationException, neither
    resolving it to the latest version nor answering ResourceNotFoundException; its version ARN
    reads.
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)
    pub = lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({"a.txt": "arn\n"})})
    control = lam.get_layer_version_by_arn(Arn=pub["LayerVersionArn"])
    assert control["Version"] == 1, f"the version ARN must read version 1; got {control['Version']!r}"
    code, msg = _error(lambda: lam.get_layer_version_by_arn(Arn=pub["LayerArn"]))
    assert code == "ValidationException", (
        f"an unversioned layer ARN must be refused with ValidationException; got {code!r}"
    )
    expected = (
        f"1 validation error detected: Value '{pub['LayerArn']}' at 'arn' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: "
        r"((arn:(aws[a-zA-Z-]*)?:lambda:(eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?-[a-z]+-\d{1}:\d{12}:"
        r"layer:[a-zA-Z0-9-_]+:[0-9]+)|(arn:[a-zA-Z0-9-]+:lambda:::awslayer:[a-zA-Z0-9-_]+))"
    )
    assert msg == expected, f"expected the exact ValidationException message {expected!r}, got {msg!r}"


def _zip(files):
    """A deflated zip of {name: text}, built in-process."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _error(fn):
    """The (code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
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

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
