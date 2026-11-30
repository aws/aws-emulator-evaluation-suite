"""layer-version-permission-is-scoped-to-one-version."""

from __future__ import annotations

import io
import json
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-version-permission-is-scoped-to-one-version"
GROUP = "layer-versions"
SERVICES = ["lambda"]

_NO_POLICY = ("ResourceNotFoundException", "No policy is associated with the given resource.")
_SID = "sim2realshare"


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A layer permission belongs to one version: a grant on version 1 is absent from version 2, the
    same StatementId is free there, and removing it from version 2 leaves version 1's grant intact.
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)
    for body in ("1\n", "2\n"):
        lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({"a.txt": body})})

    def grant(version):
        return lam.add_layer_version_permission(
            LayerName=name, VersionNumber=version, StatementId=_SID,
            Action="lambda:GetLayerVersion", Principal=ctx.account)

    def sids(version):
        doc = json.loads(lam.get_layer_version_policy(LayerName=name, VersionNumber=version)["Policy"])
        return [s["Sid"] for s in doc["Statement"]]

    grant(1)
    assert sids(1) == [_SID], f"version 1 must carry the grant; its policy lists {sids(1)!r}"
    got = _error(lambda: lam.get_layer_version_policy(LayerName=name, VersionNumber=2))
    assert got == _NO_POLICY, f"version 2 must have no policy: expected {_NO_POLICY!r}, got {got!r}"

    grant(2)
    assert sids(2) == [_SID], f"the StatementId must be free on version 2; its policy lists {sids(2)!r}"
    assert sids(1) == [_SID], f"granting on version 2 must not touch version 1; it lists {sids(1)!r}"

    lam.remove_layer_version_permission(LayerName=name, VersionNumber=2, StatementId=_SID)
    arn2 = f"arn:aws:lambda:{ctx.region}:{ctx.account}:layer:{name}:2"
    want = ("ResourceNotFoundException", f"Layer version {arn2} does not have any resource policy.")
    got = _error(lambda: lam.get_layer_version_policy(LayerName=name, VersionNumber=2))
    assert got == want, f"version 2's policy must be gone: expected {want!r}, got {got!r}"
    assert sids(1) == [_SID], f"removing from version 2 must leave version 1's grant; it lists {sids(1)!r}"


def _zip(files):
    """A deflated zip of {name: text}, built in-process."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _error(fn) -> tuple[str, str]:
    """(code, message) of a call real AWS refuses; an unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _layer_name(ctx):
    """A unique layer name whose every listed version is deleted at cleanup; a failed delete raises."""
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-lyrperm-")

    def _drop():
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
            for lv in page.get("LayerVersions") or []:
                lam.delete_layer_version(LayerName=name, VersionNumber=lv["Version"])

    ctx.on_cleanup(_drop)
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
