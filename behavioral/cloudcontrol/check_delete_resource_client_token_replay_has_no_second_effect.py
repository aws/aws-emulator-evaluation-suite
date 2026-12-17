"""delete-resource-client-token-replay-has-no-second-effect."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-resource-client-token-replay-has-no-second-effect'
GROUP = 'idempotency'
SERVICES = ['cloudcontrol', 'logs']

LOG_GROUP_TYPE = "AWS::Logs::LogGroup"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(cc, request_token: str, budget_s: float) -> tuple[dict, float]:
    """Poll a resource request until it leaves PENDING/IN_PROGRESS; returns the event and seconds taken."""
    start = time.monotonic()
    while True:
        event = cc.get_resource_request_status(RequestToken=request_token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event, time.monotonic() - start
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _group_names(logs, name: str) -> list[str]:
    groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
    return [g["logGroupName"] for g in groups if g["logGroupName"] == name]


def _await_absent(logs, name: str, budget_s: float) -> None:
    """Poll until CloudWatch Logs no longer lists the group; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while _group_names(logs, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"log group still listed {budget_s:.0f}s after its delete succeeded")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Re-sending DeleteResource with the same ClientToken returns the original request and,
    once that delete has succeeded, never deletes a same-named log group created afterwards.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/APIReference/API_DeleteResource.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(30.0, min(120.0, left / 5))
    name = ctx.unique_name("sim2real-behav-ccdel-")

    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    created = cc.create_resource(
        TypeName=LOG_GROUP_TYPE, ClientToken=str(uuid.uuid4()),
        DesiredState=json.dumps({"LogGroupName": name, "RetentionInDays": 1,
                                 "Tags": [{"Key": "sim2real", "Value": CHECK}]}),
    )["ProgressEvent"]
    event, _ = _settle(cc, created["RequestToken"], budget)
    assert event["OperationStatus"] == "SUCCESS", f"the create ended {event!r}"

    token = str(uuid.uuid4())
    first = cc.delete_resource(TypeName=LOG_GROUP_TYPE, Identifier=name,
                               ClientToken=token)["ProgressEvent"]
    original = first["RequestToken"]
    retry = cc.delete_resource(TypeName=LOG_GROUP_TYPE, Identifier=name,
                               ClientToken=token)["ProgressEvent"]
    assert retry["RequestToken"] == original, (
        f"a retry with the same ClientToken opened request {retry['RequestToken']!r}, "
        f"not the original {original!r}"
    )
    assert (retry["Operation"], retry["Identifier"]) == ("DELETE", name), (
        f"the retry answered {retry['Operation']!r} on {retry['Identifier']!r}"
    )

    done, latency = _settle(cc, original, budget)
    assert done["OperationStatus"] == "SUCCESS", f"the delete ended {done!r}"
    _await_absent(logs, name, budget)

    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))

    replay = cc.delete_resource(TypeName=LOG_GROUP_TYPE, Identifier=name,
                                ClientToken=token)["ProgressEvent"]
    assert (replay["RequestToken"], replay["OperationStatus"]) == (original, "SUCCESS"), (
        f"a replay after success answered request {replay['RequestToken']!r} in "
        f"{replay['OperationStatus']!r}, not the original request in 'SUCCESS'"
    )
    # Hold the recreated group's presence for three times the measured delete latency.
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        present = _group_names(logs, name)
        assert present == [name], (
            f"the replayed token deleted the recreated log group ({window:.0f}s window)"
        )
        time.sleep(2)

    fresh = cc.delete_resource(TypeName=LOG_GROUP_TYPE, Identifier=name,
                               ClientToken=str(uuid.uuid4()))["ProgressEvent"]
    assert fresh["RequestToken"] != original, "a fresh ClientToken reused the original request"
    control, _ = _settle(cc, fresh["RequestToken"], budget)
    assert control["OperationStatus"] == "SUCCESS", f"the fresh-token delete ended {control!r}"
    _await_absent(logs, name, budget)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
