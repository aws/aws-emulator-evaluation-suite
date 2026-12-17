"""update-resource-by-log-group-arn-refused-while-progress-event-identifier-applies."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-resource-by-log-group-arn-refused-while-progress-event-identifier-applies"
GROUP = "identifier"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
TERMINAL = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """``(code, message)`` of the error ``call`` raises; a call that answers raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _without_request_values(message):
    """``message`` with the per-request id, attempt count and token replaced by placeholders."""
    message = re.sub(r"Request ID: [0-9a-f-]+", "Request ID: <id>", message)
    message = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", message)
    return re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", message)


def _token(answer):
    """The RequestToken of ``answer``'s ProgressEvent, asserted to fit the documented token shape."""
    token = answer["ProgressEvent"].get("RequestToken")
    assert isinstance(token, str) and re.fullmatch(r"[-A-Za-z0-9+/=]{16,128}", token), (
        f"the ProgressEvent carried RequestToken {token!r}"
    )
    return token


def _finished(cc, token, ctx):
    """The ProgressEvent of request ``token`` once it is terminal; raises at the deadline."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in TERMINAL:
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request stayed unfinished for {cap:.0f}s: {event!r}")
        time.sleep(2)


def _retention(logs, name, ctx, want):
    """The group's native retention once it equals ``want``; raises with the last read."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        rows = [g for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
                if g["logGroupName"] == name]
        value = rows[0].get("retentionInDays") if rows else None
        if value == want:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"native retention of the group read {value!r}, wanted {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateResource names its resource by the identifier the create ProgressEvent returned:
    the log group's Arn property is refused and changes nothing, the returned identifier applies.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-identifier.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-ccident-")
    desired = {"LogGroupName": name, "RetentionInDays": 7,
               "Tags": [{"Key": "sim2real", "Value": CHECK}]}

    started = cc.create_resource(TypeName=LOG_GROUP, DesiredState=json.dumps(desired))
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    created = _finished(cc, _token(started), ctx)
    assert (created["OperationStatus"], created.get("Identifier")) == ("SUCCESS", name), (
        f"creating the group ended as {created!r}"
    )
    identifier = created["Identifier"]

    model = json.loads(
        cc.get_resource(TypeName=LOG_GROUP, Identifier=identifier)["ResourceDescription"]["Properties"]
    )
    arn = model.get("Arn")
    assert arn == f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{name}:*", (
        f"GetResource reports Arn {arn!r} for the group"
    )

    patch = json.dumps([{"op": "replace", "path": "/RetentionInDays", "value": 14}])
    code, message = _refused(
        lambda: cc.update_resource(TypeName=LOG_GROUP, Identifier=arn, PatchDocument=patch)
    )
    expected = (
        f"{LOG_GROUP} Handler returned status FAILED: 1 validation error detected: Value at "
        "'logGroupIdentifiers' failed to satisfy constraint: Member must satisfy constraint: "
        "[Member must have length less than or equal to 2048, Member must have length greater "
        "than or equal to 1, Member must satisfy regular expression pattern: "
        r"[\w#+=/:,.@-]*] (Service: CloudWatchLogs, Status Code: 400, Request ID: <id>) "
        "(SDK Attempt Count: <n>) (HandlerErrorCode: InvalidRequest, RequestToken: <token>)"
    )
    got = (code, _without_request_values(message))
    assert got == ("InvalidRequestException", expected), (
        f"UpdateResource naming the group by its Arn answered {got!r}"
    )
    kept = _retention(logs, name, ctx, 7)
    assert kept == 7, f"the refused update changed the native retention to {kept!r}"

    applied = cc.update_resource(TypeName=LOG_GROUP, Identifier=identifier, PatchDocument=patch)
    done = _finished(cc, _token(applied), ctx)
    assert (done["OperationStatus"], done.get("Identifier")) == ("SUCCESS", name), (
        f"the update by the returned identifier ended as {done!r}"
    )
    applied_days = _retention(logs, name, ctx, 14)
    assert applied_days == 14, f"the applied update left native retention at {applied_days!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
