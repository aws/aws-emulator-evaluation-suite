"""update-log-group-progress-event-tracks-patch-onto-native-group."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-log-group-progress-event-tracks-patch-onto-native-group"
GROUP = "update"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
DAYS = 14


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ok, budget_s: float, what: str):
    """Read until ``ok`` holds of the value; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        assert time.monotonic() < deadline, f"{what} still reads {value!r} after {budget_s}s"
        time.sleep(2)


def _native(logs, name: str) -> dict:
    found = [
        g for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
        for g in page["logGroups"] if g["logGroupName"] == name
    ]
    assert len(found) == 1, f"DescribeLogGroups finds {len(found)} group(s) named {name!r}"
    return found[0]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateResource answers a ProgressEvent whose token GetResourceRequestStatus follows to
    SUCCESS, and the patched retention and tags then hold on the native log group.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-manage-requests.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ccupd-")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 30.0))

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    assert "retentionInDays" not in _native(logs, group), "a new log group starts with retention"

    patch = [
        {"op": "add", "path": "/RetentionInDays", "value": DAYS},
        {"op": "add", "path": "/Tags", "value": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "stage", "Value": "patched"},
        ]},
    ]
    started = cc.update_resource(
        TypeName=LOG_GROUP, Identifier=group, PatchDocument=json.dumps(patch)
    )["ProgressEvent"]
    token = started["RequestToken"]
    assert UUID.fullmatch(token), f"the update's RequestToken reads {token!r}"
    assert (started["TypeName"], started["Identifier"], started["Operation"]) == (
        LOG_GROUP, group, "UPDATE",
    ), f"the update's first ProgressEvent is {started!r}"
    assert started["OperationStatus"] in ("PENDING", "IN_PROGRESS", "SUCCESS"), (
        f"the update starts as {started['OperationStatus']!r}"
    )

    final = _until(
        lambda: cc.get_resource_request_status(RequestToken=token)["ProgressEvent"],
        lambda e: e["OperationStatus"] not in ("PENDING", "IN_PROGRESS"),
        budget, "the update request",
    )
    assert (final["OperationStatus"], final["RequestToken"], final["Operation"]) == (
        "SUCCESS", token, "UPDATE",
    ), f"the update request ended as {final!r}"
    assert (final["TypeName"], final["Identifier"]) == (LOG_GROUP, group), (
        f"the settled ProgressEvent names {final['TypeName']!r} / {final['Identifier']!r}"
    )

    native = _until(lambda: _native(logs, group), lambda g: g.get("retentionInDays") == DAYS,
                    budget, "the native log group")
    arn = native["logGroupArn"]
    tags_now = _until(lambda: logs.list_tags_for_resource(resourceArn=arn)["tags"],
                      lambda t: t.get("stage") == "patched", budget, "the native tags")
    assert tags_now == {"sim2real": CHECK, "stage": "patched"}, (
        f"the native log group carries tags {tags_now!r}"
    )

    model = json.loads(
        cc.get_resource(TypeName=LOG_GROUP, Identifier=group)["ResourceDescription"]["Properties"]
    )
    read_tags = {t["Key"]: t["Value"] for t in model.get("Tags", [])}
    assert (model.get("RetentionInDays"), read_tags) == (DAYS, tags_now), (
        f"GetResource reads retention {model.get('RetentionInDays')!r} and tags {read_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
