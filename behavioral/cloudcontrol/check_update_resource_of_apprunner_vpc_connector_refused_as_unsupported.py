"""update-resource-of-apprunner-vpc-connector-refused-as-unsupported."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-resource-of-apprunner-vpc-connector-refused-as-unsupported"
GROUP = "unsupported-action"
SERVICES = ["cloudcontrol"]

CONNECTOR_TYPE = "AWS::AppRunner::VpcConnector"
LOG_TYPE = "AWS::Logs::LogGroup"
DONE = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}


def _finish(cc, token, label):
    """Poll request ``token`` to a terminal ProgressEvent, giving up after 180 s."""
    limit = time.monotonic() + 180
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in DONE:
            return event
        if time.monotonic() > limit:
            raise AssertionError(f"{label} was still {event['OperationStatus']!r} after 180 s")
        time.sleep(2)


def _drop_log_group(cc, name):
    """Delete the log group through Cloud Control; only a NotFound outcome counts as already gone."""
    try:
        token = cc.delete_resource(TypeName=LOG_TYPE, Identifier=name)["ProgressEvent"]["RequestToken"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    event = _finish(cc, token, "log group delete")
    if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
        raise AssertionError(f"log group delete ended {event!r}")


def _refusal(call):
    """(code, message) ``call`` is refused with; it raises if the call goes through."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the update should have been refused, but returned {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateResource on AWS::AppRunner::VpcConnector is refused as unsupported before any lookup,
    while an updatable type takes the same kind of patch and the connector type still lists.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/supported-resources.html
    """
    cc = ctx.client("cloudcontrol")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    name = ctx.unique_name("sim2real-cc-vpcc-")

    created = cc.create_resource(TypeName=LOG_TYPE, DesiredState=json.dumps({
        "LogGroupName": name, "RetentionInDays": 1,
        "Tags": [{"Key": "sim2real", "Value": CHECK}]}))
    ctx.on_cleanup(lambda: _drop_log_group(cc, name))
    event = _finish(cc, created["ProgressEvent"]["RequestToken"], "log group create")
    assert event["OperationStatus"] == "SUCCESS", f"log group create ended {event!r}"
    assert event["Identifier"] == name, f"the create reported identifier {event['Identifier']!r}"

    # Positive control: an updatable type applies a replace patch, read back independently.
    patch = json.dumps([{"op": "replace", "path": "/RetentionInDays", "value": 3}])
    token = cc.update_resource(TypeName=LOG_TYPE, Identifier=name, PatchDocument=patch)[
        "ProgressEvent"]["RequestToken"]
    event = _finish(cc, token, "log group update")
    assert event["OperationStatus"] == "SUCCESS", f"log group update ended {event!r}"
    props = json.loads(cc.get_resource(TypeName=LOG_TYPE, Identifier=name)[
        "ResourceDescription"]["Properties"])
    assert props.get("RetentionInDays") == 3, (
        f"after the update the log group reads RetentionInDays {props.get('RetentionInDays')!r}, expected 3"
    )

    connector = (f"arn:{partition}:apprunner:{ctx.region}:{ctx.account}:vpcconnector/"
                 f"{name}/1/{uuid.uuid4().hex}")
    got = _refusal(lambda: cc.update_resource(
        TypeName=CONNECTOR_TYPE, Identifier=connector,
        PatchDocument=json.dumps([{"op": "replace", "path": "/SecurityGroups", "value": []}])))
    want = ("UnsupportedActionException",
            f"Resource type {CONNECTOR_TYPE} does not support UPDATE action")
    assert got == want, f"updating a VPC connector answered {got!r}, expected {want!r}"

    # The type keeps its list handler: every listed identifier is a VPC connector ARN here.
    pages = cc.get_paginator("list_resources").paginate(TypeName=CONNECTOR_TYPE)
    listed = []
    for page in pages:
        assert page["TypeName"] == CONNECTOR_TYPE, f"the list echoed TypeName {page['TypeName']!r}"
        listed += [d["Identifier"] for d in page["ResourceDescriptions"]]
    shape = (rf"arn:{re.escape(partition)}:apprunner:{re.escape(ctx.region)}:{ctx.account}:"
             r"vpcconnector/[A-Za-z0-9][A-Za-z0-9_-]{3,39}/[0-9]+/[0-9a-f]{32}")
    odd = [i for i in listed if not re.fullmatch(shape, i)]
    assert not odd, f"{len(odd)} listed identifier(s) are not VPC connector ARNs of this account: {odd[:3]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
