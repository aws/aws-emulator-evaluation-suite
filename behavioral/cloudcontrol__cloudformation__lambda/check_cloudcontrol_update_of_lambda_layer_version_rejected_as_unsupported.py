"""cloudcontrol-update-of-lambda-layer-version-rejected-as-unsupported."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-update-of-lambda-layer-version-rejected-as-unsupported"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "cloudformation", "lambda"]

_TYPE = "AWS::Lambda::LayerVersion"
_LAYER_GONE = ("ResourceNotFoundException", "The resource you requested does not exist.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` the call is refused with; a call that is answered raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _layer_zip() -> bytes:
    """A one-module Python layer archive written in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("python/layer_marker.py", "MARKER = 'layer content'\n")
    return buf.getvalue()


def _finished(cc, token: str, budget_s: float = 120.0) -> dict:
    """The ProgressEvent of a Cloud Control request once it is no longer PENDING or IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cloud Control refuses UpdateResource on AWS::Lambda::LayerVersion, an IMMUTABLE type whose
    registry schema has no update handler; Lambda keeps the version as published, and Cloud Control
    still reads and deletes it.
    """
    cfn = ctx.client("cloudformation")
    cc = ctx.client("cloudcontrol")
    lam = ctx.client("lambda")

    described = cfn.describe_type(Type="RESOURCE", TypeName=_TYPE)
    handlers = sorted(json.loads(described["Schema"])["handlers"])
    assert (described["ProvisioningType"], handlers) == (
        "IMMUTABLE", ["create", "delete", "list", "read"]), (
        f"the registry reads {_TYPE} as {described['ProvisioningType']!r} with handlers {handlers!r}")

    layer = ctx.unique_name("sim2real-xsvc-cclv-")
    published = lam.publish_layer_version(
        LayerName=layer, Description="as published", Content={"ZipFile": _layer_zip()},
    )
    arn = published["LayerVersionArn"]
    ctx.on_cleanup(_teardown(
        lambda v=published["Version"]: lam.delete_layer_version(LayerName=layer, VersionNumber=v),
        "ResourceNotFoundException"))

    # Positive control: Cloud Control's read handler serves the version Lambda published.
    read = cc.get_resource(TypeName=_TYPE, Identifier=arn)["ResourceDescription"]
    props = json.loads(read["Properties"])
    assert (read["Identifier"], props.get("LayerVersionArn"), props.get("LayerName"),
            props.get("Description")) == (arn, arn, layer, "as published"), (
        f"Cloud Control reads the layer version as {read!r}")

    got = _refusal(lambda: cc.update_resource(
        TypeName=_TYPE, Identifier=arn,
        PatchDocument=json.dumps([{"op": "replace", "path": "/Description", "value": "patched"}]),
    ))
    want = ("UnsupportedActionException", f"Resource type {_TYPE} does not support UPDATE action")
    assert got == want, f"expected {want!r}, got {got!r}"

    after = lam.get_layer_version_by_arn(Arn=arn)
    assert (after["Version"], after["Description"]) == (published["Version"], "as published"), (
        f"Lambda reads the layer version as {after['Version']!r} {after['Description']!r}")
    versions = [v["LayerVersionArn"]
                for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer)
                for v in page["LayerVersions"]]
    assert versions == [arn], f"the layer's versions after the refused update are {versions!r}"

    # The delete handler the schema declares still works, and Lambda then reads the version gone.
    started = cc.delete_resource(TypeName=_TYPE, Identifier=arn)["ProgressEvent"]
    event = _finished(cc, started["RequestToken"])
    assert event["OperationStatus"] == "SUCCESS", f"the Cloud Control delete ended {event!r}"
    assert _refusal(lambda: lam.get_layer_version_by_arn(Arn=arn)) == _LAYER_GONE, (
        "Lambda still serves the layer version Cloud Control deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
