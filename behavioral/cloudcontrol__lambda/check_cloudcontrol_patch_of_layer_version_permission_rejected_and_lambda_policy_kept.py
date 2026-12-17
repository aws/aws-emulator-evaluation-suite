"""cloudcontrol-patch-of-layer-version-permission-rejected-and-lambda-policy-kept."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-patch-of-layer-version-permission-rejected-and-lambda-policy-kept"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "lambda"]

_GRANT_TYPE = "AWS::Lambda::LayerVersionPermission"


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


def _error_of(call) -> tuple:
    """``(code, message)`` of the refusal; a call AWS answers instead raises."""
    try:
        answered = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answered!r}")


def _archive() -> bytes:
    """A small layer zip holding one check-written module."""
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as zf:
        zf.writestr("python/grant_probe.py", "VALUE = 1\n")
    return raw.getvalue()


def _await_request(cc, token: str, budget_s: float = 150.0) -> dict:
    """Poll a Cloud Control request until it leaves PENDING / IN_PROGRESS; return its event."""
    stop = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"Cloud Control request stuck at {event!r} after {budget_s}s")
        time.sleep(2)


def _drop_grant(cc, grant_id: str) -> None:
    """Delete the grant through Cloud Control; a request ending in NotFound means it is gone."""
    try:
        token = cc.delete_resource(TypeName=_GRANT_TYPE,
                                   Identifier=grant_id)["ProgressEvent"]["RequestToken"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    event = _await_request(cc, token)
    if event["OperationStatus"] == "SUCCESS" or event.get("ErrorCode") == "NotFound":
        return
    raise AssertionError(f"Cloud Control could not delete the grant: {event!r}")


def _statement_ids(lam, layer: str, version: int) -> list:
    """Sids of the layer version's resource policy, read from Lambda itself."""
    policy = lam.get_layer_version_policy(LayerName=layer, VersionNumber=version)["Policy"]
    return sorted(s["Sid"] for s in json.loads(policy)["Statement"])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cloud Control grants a layer version permission Lambda then enforces in its policy, but
    refuses to patch it with UnsupportedActionException: the type has no update handler, and the
    Lambda policy keeps the original grant until Cloud Control deletes it.
    """
    cc = ctx.client("cloudcontrol")
    lam = ctx.client("lambda")

    layer = ctx.unique_name("sim2real-xsvc-lvp-")
    out = lam.publish_layer_version(LayerName=layer, Content={"ZipFile": _archive()},
                                    Description="grant subject")
    version = out["Version"]
    version_arn = out["LayerVersionArn"]
    ctx.on_cleanup(_teardown(
        lambda v=version: lam.delete_layer_version(LayerName=layer, VersionNumber=v),
        "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:layer:{re.escape(layer)}:{version}",
        version_arn), f"published layer version ARN has an unexpected form: {version_arn!r}"

    started = cc.create_resource(TypeName=_GRANT_TYPE, DesiredState=json.dumps({
        "LayerVersionArn": version_arn, "Action": "lambda:GetLayerVersion",
        "Principal": ctx.account,
    }))["ProgressEvent"]
    created = _await_request(cc, started["RequestToken"])
    grant_id = created.get("Identifier")
    if grant_id:
        ctx.on_cleanup(lambda g=grant_id: _drop_grant(cc, g))
    assert created["OperationStatus"] == "SUCCESS", f"Cloud Control create ended {created!r}"
    assert isinstance(grant_id, str) and grant_id.startswith(version_arn), (
        f"the grant's identifier does not name its layer version: {grant_id!r}")

    sids_before = _statement_ids(lam, layer, version)
    assert len(sids_before) == 1, f"Lambda holds {len(sids_before)} statements: {sids_before!r}"

    refused = _error_of(lambda: cc.update_resource(
        TypeName=_GRANT_TYPE, Identifier=grant_id,
        PatchDocument=json.dumps([{"op": "replace", "path": "/Action",
                                   "value": "lambda:ListLayerVersions"}])))
    expected = ("UnsupportedActionException",
                f"Resource type {_GRANT_TYPE} does not support UPDATE action")
    assert refused == expected, f"expected {expected!r}, the patch was answered {refused!r}"

    sids_after = _statement_ids(lam, layer, version)
    assert sids_after == sids_before, (
        f"Lambda's policy changed after the refused patch: {sids_before!r} -> {sids_after!r}")
    policy = json.loads(lam.get_layer_version_policy(LayerName=layer,
                                                     VersionNumber=version)["Policy"])
    actions = [s["Action"] for s in policy["Statement"]]
    assert actions == ["lambda:GetLayerVersion"], f"Lambda's granted actions are {actions!r}"

    # The delete handler the type does declare removes the grant from Lambda's policy.
    removal = _await_request(cc, cc.delete_resource(
        TypeName=_GRANT_TYPE, Identifier=grant_id)["ProgressEvent"]["RequestToken"])
    assert removal["OperationStatus"] == "SUCCESS", f"Cloud Control delete ended {removal!r}"
    gone = _error_of(lambda: lam.get_layer_version_policy(LayerName=layer, VersionNumber=version))
    assert gone == ("ResourceNotFoundException",
                    f"Layer version {version_arn} does not have any resource policy."), (
        f"Lambda's policy after the grant was deleted reads {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
