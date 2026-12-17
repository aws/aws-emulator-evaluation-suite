"""update-log-group-retention-outside-allowed-values-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-log-group-retention-outside-allowed-values-rejected"
GROUP = "validation"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
START_DAYS = 7
# RetentionInDays is an enum in the type schema: 1, 3, 5, 7, 14, ... so 2 is not allowed and 3 is.
OUTSIDE = 2
NEIGHBOUR = 3


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _replace(days: int) -> str:
    return json.dumps([{"op": "replace", "path": "/RetentionInDays", "value": days}])


def _refusal(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it returned {result!r}")


def _settle(cc, event: dict, budget_s: float) -> dict:
    """Poll GetResourceRequestStatus until the request leaves PENDING and IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        assert time.monotonic() < deadline, f"the update is still {event!r} after {budget_s}s"
        time.sleep(2)
        event = cc.get_resource_request_status(RequestToken=event["RequestToken"])[
            "ProgressEvent"
        ]


def _native_days(logs, name: str):
    found = [
        g for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
        for g in page["logGroups"] if g["logGroupName"] == name
    ]
    assert len(found) == 1, f"DescribeLogGroups finds {len(found)} group(s) named {name!r}"
    return found[0].get("retentionInDays")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateResource refuses a LogGroup RetentionInDays outside the schema's allowed values and
    changes nothing, while the adjacent allowed value applies to the native log group.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-update.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ccret-")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 30.0))

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.put_retention_policy(logGroupName=group, retentionInDays=START_DAYS)

    got = _refusal(lambda: cc.update_resource(
        TypeName=LOG_GROUP, Identifier=group, PatchDocument=_replace(OUTSIDE)
    ))
    assert got == ("ValidationException", (
        "Model validation failed (#/RetentionInDays: #: only 1 subschema matches out of 2\n"
        "#/RetentionInDays: failed validation constraint for keyword [enum])"
    )), f"the out-of-set retention got {got!r}"

    model = json.loads(
        cc.get_resource(TypeName=LOG_GROUP, Identifier=group)["ResourceDescription"]["Properties"]
    )
    assert model.get("RetentionInDays") == START_DAYS, (
        f"after the refusal Cloud Control reads RetentionInDays {model.get('RetentionInDays')!r}"
    )
    native = _native_days(logs, group)
    assert native == START_DAYS, f"after the refusal the log group retains {native!r} days"

    event = cc.update_resource(
        TypeName=LOG_GROUP, Identifier=group, PatchDocument=_replace(NEIGHBOUR)
    )["ProgressEvent"]
    final = _settle(cc, event, budget)
    assert final["OperationStatus"] == "SUCCESS", f"the allowed neighbour's update ended {final!r}"
    native = _native_days(logs, group)
    assert native == NEIGHBOUR, f"after the allowed update the log group retains {native!r} days"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
