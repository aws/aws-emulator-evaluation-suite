"""cloudcontrol-update-of-iot-job-template-rejected-while-thing-patch-applies."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-update-of-iot-job-template-rejected-while-thing-patch-applies"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "iot"]

_IOT_GONE = ("ResourceNotFoundException",)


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
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected the update to be refused, but it was accepted: {result!r}")


def _settle(cc, token: str, budget_s: float = 120.0) -> dict:
    """Poll a Cloud Control request by its token until it leaves PENDING and IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cloud Control refuses UpdateResource on an AWS::IoT::JobTemplate, a type with no update
    handler, and IoT keeps the template's description, while a patch to an IoT thing applies.
    """
    iot = ctx.client("iot")
    cc = ctx.client("cloudcontrol")
    thing = ctx.unique_name("sim2real-xsvc-cct-")
    template_id = ctx.unique_name("sim2real-xsvc-ccjt-")

    iot.create_thing(thingName=thing, attributePayload={"attributes": {"stage": "one"}})
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), *_IOT_GONE))
    iot.create_job_template(
        jobTemplateId=template_id,
        description="original template text",
        document=json.dumps({"operation": "noop"}),
        tags=[{"Key": "sim2real", "Value": template_id}],
    )
    ctx.on_cleanup(_teardown(
        lambda: iot.delete_job_template(jobTemplateId=template_id), *_IOT_GONE))

    # Positive control: the same Cloud Control call on an updatable IoT type reaches IoT.
    started = cc.update_resource(
        TypeName="AWS::IoT::Thing", Identifier=thing,
        PatchDocument=json.dumps([
            {"op": "replace", "path": "/AttributePayload/Attributes/stage", "value": "two"}
        ]),
    )["ProgressEvent"]
    event = _settle(cc, started["RequestToken"])
    assert event["OperationStatus"] == "SUCCESS", f"thing patch ended {event!r}"
    attrs = iot.describe_thing(thingName=thing)["attributes"]
    assert attrs == {"stage": "two"}, f"IoT reads the patched thing's attributes as {attrs!r}"

    got = _refusal(lambda: cc.update_resource(
        TypeName="AWS::IoT::JobTemplate", Identifier=template_id,
        PatchDocument=json.dumps([
            {"op": "replace", "path": "/Description", "value": "changed template text"}
        ]),
    ))
    want = ("UnsupportedActionException",
            "Resource type AWS::IoT::JobTemplate does not support UPDATE action")
    assert got == want, f"expected {want!r}, got {got!r}"

    described = iot.describe_job_template(jobTemplateId=template_id)
    assert described["description"] == "original template text", (
        f"IoT reads the template's description as {described['description']!r}"
    )
    assert json.loads(described["document"]) == {"operation": "noop"}, (
        f"IoT reads the template's document as {described['document']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
