"""cancel-resource-request-progress-event-names-the-stack-it-cancels."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-resource-request-progress-event-names-the-stack-it-cancels"
GROUP = "lifecycle"
SERVICES = ["cloudcontrol", "cloudformation"]

STACK = "AWS::CloudFormation::Stack"
UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
FINAL = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")
STACK_ENDED = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED")
# The latch resource completes only when this check signals it, so the create stays open.
LATCH = json.dumps({
    "Resources": {
        "Latch": {
            "Type": "AWS::CloudFormation::WaitCondition",
            "CreationPolicy": {"ResourceSignal": {"Count": 1, "Timeout": "PT15M"}},
        }
    }
})


def _wait(read, done, seconds, what):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` after ``seconds``."""
    limit = time.monotonic() + seconds
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"{what}: still {value!r} after {seconds} s")
        time.sleep(2)


def _latch_open(cfn, stack):
    try:
        res = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Latch")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return False
        raise
    return res["StackResourceDetail"]["ResourceStatus"] == "CREATE_IN_PROGRESS"


def _stack_status(cfn, stack):
    return cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]


def _dispose(cfn, stack):
    """Release the latch if it still waits, then delete the stack and wait for DELETE_COMPLETE."""
    try:
        stack_id = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackId"]
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "ValidationError" and err["Message"].endswith("does not exist"):
            return
        raise
    if _latch_open(cfn, stack_id):
        cfn.signal_resource(StackName=stack_id, LogicalResourceId="Latch",
                            UniqueId="teardown", Status="SUCCESS")
    _wait(lambda: _stack_status(cfn, stack_id), lambda s: s in STACK_ENDED, 300,
          "stack settling before delete")
    cfn.delete_stack(StackName=stack_id)
    _wait(lambda: _stack_status(cfn, stack_id), lambda s: s == "DELETE_COMPLETE", 300,
          "stack deletion")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The ProgressEvent CancelResourceRequest returns carries the primary identifier of the
    resource being created, the one ListResourceRequests reports and CloudFormation resolves.
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-cc-cxid-")

    begun = cc.create_resource(TypeName=STACK, DesiredState=json.dumps({
        "StackName": name, "TemplateBody": LATCH,
        "Tags": [{"Key": "sim2real", "Value": CHECK}]}))["ProgressEvent"]
    token = begun["RequestToken"]
    ctx.on_cleanup(lambda: _dispose(cfn, name))

    open_event = _wait(
        lambda: cc.get_resource_request_status(RequestToken=token)["ProgressEvent"],
        lambda e: e.get("Identifier") or e["OperationStatus"] in FINAL, 120,
        "create naming its stack")
    assert open_event["OperationStatus"] == "IN_PROGRESS", (
        f"the latched create should still be open, got {open_event!r}"
    )
    ident = open_event["Identifier"]
    arn = (rf"arn:aws:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
           rf"{re.escape(name)}/{UUID}")
    assert re.fullmatch(arn, ident), (
        f"the in-progress identifier is not an ARN of stack/{name}/<uuid> in this account "
        f"and Region"
    )
    _wait(lambda: _latch_open(cfn, ident), bool, 120, "latch waiting for its signal")

    cancelled = cc.cancel_resource_request(RequestToken=token)["ProgressEvent"]
    shown = {k: cancelled.get(k) for k in ("RequestToken", "TypeName", "Operation", "Identifier")}
    assert shown == {"RequestToken": token, "TypeName": STACK, "Operation": "CREATE",
                     "Identifier": ident}, (
        f"the cancel's ProgressEvent carries {sorted(k for k, v in shown.items() if v)} with "
        f"TypeName {shown['TypeName']!r} and Operation {shown['Operation']!r}; identifier match: "
        f"{shown['Identifier'] == ident}"
    )

    final = _wait(
        lambda: cc.get_resource_request_status(RequestToken=token)["ProgressEvent"],
        lambda e: e["OperationStatus"] in FINAL, 180, "cancelled request ending")
    assert (final["OperationStatus"], final.get("Identifier") == ident) == ("CANCEL_COMPLETE", True), (
        f"the cancelled request ended {final['OperationStatus']!r}; identifier kept: "
        f"{final.get('Identifier') == ident}"
    )

    summaries = []
    for page in cc.get_paginator("list_resource_requests").paginate(
            ResourceRequestStatusFilter={"Operations": ["CREATE"],
                                         "OperationStatuses": ["CANCEL_COMPLETE"]}):
        summaries += [s for s in page["ResourceRequestStatusSummaries"]
                      if s["RequestToken"] == token]
    assert [(s.get("Identifier") == ident, s["TypeName"]) for s in summaries] == [(True, STACK)], (
        f"ListResourceRequests holds {len(summaries)} row(s) for the cancelled request: "
        f"{[(s.get('Identifier') == ident, s['TypeName']) for s in summaries]!r}"
    )

    # The identifier is the stack's own: CloudFormation resolves it to the stack this check named.
    resolved = cfn.describe_stacks(StackName=ident)["Stacks"][0]
    assert (resolved["StackId"], resolved["StackName"]) == (ident, name), (
        f"CloudFormation resolves the identifier to stack {resolved['StackName']!r}, "
        f"expected {name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
