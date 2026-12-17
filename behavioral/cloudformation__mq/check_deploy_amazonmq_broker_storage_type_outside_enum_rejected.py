"""deploy-amazonmq-broker-storage-type-outside-enum-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-amazonmq-broker-storage-type-outside-enum-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "mq"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_PATH = "/Resources/Broker/Properties/StorageType"
_EXPECTED = {
    "NFS": ("CREATE_FAILED", {("Broker", "PROPERTY_VALIDATION", "FAILED", _PATH)}, ()),
    "EFS": ("CREATE_FAILED", set(), (("Specify at least one user.", "InvalidRequest"),)),
}
_HANDLER = re.compile(
    r'^Resource handler returned message: "(?P<message>.*?) \(Service: Mq, Status Code: 400, '
    r'Request ID: [^)]*\)(?: \(SDK Attempt Count: \d+\))?" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$"
)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId; raise unless DELETE_COMPLETE. Safe to call twice."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        wait_stack(cf, stack_id, _TERMINAL, 900.0)
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 900.0)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _template(broker: str, storage: str) -> str:
    """One broker and no user, so the request can never become a broker whatever is checked."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Broker": {"Type": "AWS::AmazonMQ::Broker", "Properties": {
            "BrokerName": broker,
            "EngineType": "ACTIVEMQ",
            "DeploymentMode": "SINGLE_INSTANCE",
            "HostInstanceType": "mq.t3.micro",
            "StorageType": storage,
            "PubliclyAccessible": False,
        }}},
    })


def _refusal(cf, stack_id: str) -> tuple:
    """Where the Broker was refused: its early-validation rows and the handler's (message, code)."""
    events = [e for page in cf.get_paginator("describe_events").paginate(StackName=stack_id)
              for e in page.get("OperationEvents", [])]
    validation = {
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationPath"))
        for e in events if e.get("EventType") == "VALIDATION_ERROR"
    }
    stack_events = [e for page in cf.get_paginator("describe_stack_events").paginate(
        StackName=stack_id) for e in page["StackEvents"]]
    handler = []
    for e in stack_events:
        if e["LogicalResourceId"] == "Broker" and e["ResourceStatus"] == "CREATE_FAILED":
            m = _HANDLER.match(e.get("ResourceStatusReason", ""))
            assert m is not None, "the Broker failure is not a resource-handler refusal"
            handler.append((m["message"], m["code"]))
    return validation, tuple(handler)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::AmazonMQ::Broker whose StorageType is outside EBS and EFS is refused for that
    property, while the same broker naming EFS is refused only for naming no user.
    """
    cf = ctx.client("cloudformation")
    got = {}
    for storage in _EXPECTED:
        stack = ctx.unique_name(f"sim2real-cfnmq-stenum-{storage.lower()}-")
        broker = ctx.unique_name("sim2real-mq-stenum-")
        created = {}
        ctx.on_cleanup(lambda c=created: delete_stack(cf, c["StackId"]) if c else None)
        created["StackId"] = cf.create_stack(
            StackName=stack, TemplateBody=_template(broker, storage),
            Tags=[{"Key": "sim2real", "Value": stack}], OnFailure="DO_NOTHING",
        )["StackId"]
        status = wait_stack(cf, created["StackId"], timeout_s=_cap(ctx, 600.0))
        got[storage] = (status, *_refusal(cf, created["StackId"]))
    assert got == _EXPECTED, f"refusals by StorageType {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
