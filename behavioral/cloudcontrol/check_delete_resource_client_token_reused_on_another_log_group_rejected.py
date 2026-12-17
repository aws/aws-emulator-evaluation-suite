"""delete-resource-client-token-reused-on-another-log-group-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-resource-client-token-reused-on-another-log-group-rejected'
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _finish(cc, request_token: str, budget_s: float) -> dict:
    """Poll a resource request until it leaves PENDING/IN_PROGRESS and return its event."""
    deadline = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=request_token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _exists(logs, name: str) -> bool:
    groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
    return any(g["logGroupName"] == name for g in groups)


def _await_absent(logs, name: str, budget_s: float) -> None:
    """Poll until CloudWatch Logs no longer lists the group; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while _exists(logs, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"log group still listed {budget_s:.0f}s after its delete succeeded")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A ClientToken already spent deleting one log group refuses a delete of another with
    ClientTokenConflictException, and that group survives until a fresh token deletes it.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/APIReference/API_DeleteResource.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(30.0, min(120.0, left / 4))
    first = ctx.unique_name("sim2real-behav-cctka-")
    second = ctx.unique_name("sim2real-behav-cctkb-")

    for name in (first, second):
        logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda n=name: logs.delete_log_group(logGroupName=n),
                                 "ResourceNotFoundException"))

    token = str(uuid.uuid4())
    spent = cc.delete_resource(TypeName=LOG_GROUP_TYPE, Identifier=first,
                               ClientToken=token)["ProgressEvent"]
    done = _finish(cc, spent["RequestToken"], budget)
    assert done["OperationStatus"] == "SUCCESS", f"the first delete ended {done!r}"
    _await_absent(logs, first, budget)

    got = _refusal(lambda: cc.delete_resource(TypeName=LOG_GROUP_TYPE, Identifier=second,
                                              ClientToken=token))
    expected = (
        "ClientTokenConflictException",
        f"ClientToken {token} is already associated with an existing operation with "
        f"RequestToken {spent['RequestToken']}",
    )
    assert got == expected, f"reusing the token on another group gave {got!r}, expected {expected!r}"
    assert _exists(logs, second), "the refused delete still removed the second log group"

    control = cc.delete_resource(TypeName=LOG_GROUP_TYPE, Identifier=second,
                                 ClientToken=str(uuid.uuid4()))["ProgressEvent"]
    assert control["RequestToken"] != spent["RequestToken"], (
        "a fresh token was answered with the spent token's request"
    )
    ended = _finish(cc, control["RequestToken"], budget)
    assert ended["OperationStatus"] == "SUCCESS", f"the fresh-token delete ended {ended!r}"
    _await_absent(logs, second, budget)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
