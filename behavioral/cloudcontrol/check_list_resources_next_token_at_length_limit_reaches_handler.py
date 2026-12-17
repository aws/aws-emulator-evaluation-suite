"""list-resources-next-token-at-length-limit-reaches-handler."""
from __future__ import annotations

import json
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-resources-next-token-at-length-limit-reaches-handler'
GROUP = 'validation'
SERVICES = ['cloudcontrol', 'logs']

_STREAM_TYPE = "AWS::Logs::LogStream"
_TOKEN_MAX = 4096
_HANDLER_PREFIX = (
    f"{_STREAM_TYPE} Handler returned status FAILED: Pagination token in request is invalid. "
    "Only token from previous list call or null is valid. (Service: CloudWatchLogs, "
    "Status Code: 400, Request ID: "
)


def _drop_missing(undo, code: str):
    """A cleanup running ``undo()`` that accepts only ``code`` as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _uuid_between(message: str, start: str, end: str) -> str:
    """The value between ``start`` and ``end`` in ``message``, which must parse as a UUID."""
    assert start in message, f"message lacks {start!r}: {message!r}"
    value = message.split(start, 1)[1].split(end, 1)[0]
    try:
        uuid.UUID(value)
    except ValueError:
        raise AssertionError(f"{start.strip()} is not a UUID in {message!r}") from None
    return value


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ListResources NextToken of exactly 4096 characters passes request validation and reaches
    the type's handler, which refuses it as a token no earlier list call issued; at 4097
    characters the request is refused by validation before the handler runs.
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-cctok-")
    stream = ctx.unique_name("sim2real-behav-cctoks-")

    logs.create_log_group(logGroupName=group)
    ctx.on_cleanup(_drop_missing(lambda: logs.delete_log_group(logGroupName=group),
                                 "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    ctx.on_cleanup(_drop_missing(
        lambda: logs.delete_log_stream(logGroupName=group, logStreamName=stream),
        "ResourceNotFoundException"))

    model = json.dumps({"LogGroupName": group})
    listed = cc.list_resources(TypeName=_STREAM_TYPE, ResourceModel=model)
    ids = [d["Identifier"] for d in listed["ResourceDescriptions"]]
    assert ids == [f"{group}|{stream}"], f"listing the group's streams returned {ids!r}"
    assert "NextToken" not in listed, f"a one-stream listing carried NextToken: {listed!r}"

    at_limit = "Tk" * (_TOKEN_MAX // 2)
    code, msg = _refusal(lambda: cc.list_resources(
        TypeName=_STREAM_TYPE, ResourceModel=model, NextToken=at_limit))
    assert code == "InvalidRequestException", (
        f"a {_TOKEN_MAX}-character token was refused with {code!r}: {msg!r}"
    )
    request_id = _uuid_between(msg, "Request ID: ", ")")
    request_token = _uuid_between(msg, "RequestToken: ", ")")
    expected = (
        re.escape(f"{_HANDLER_PREFIX}{request_id}) ")
        + r"\(SDK Attempt Count: [1-9]\d*\) "
        + re.escape(f"(HandlerErrorCode: InvalidRequest, RequestToken: {request_token})")
    )
    assert re.fullmatch(expected, msg), (
        f"handler refusal message was {msg!r}, expected a match of {expected!r}"
    )

    over = at_limit + "T"
    code, msg = _refusal(lambda: cc.list_resources(
        TypeName=_STREAM_TYPE, ResourceModel=model, NextToken=over))
    expected = (
        f"1 validation error detected: Value '{over}' at 'nextToken' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_TOKEN_MAX}"
    )
    assert (code, msg) == ("ValidationException", expected), (
        f"a {_TOKEN_MAX + 1}-character token was refused with {code!r}: {msg[-200:]!r}"
    )

    again = cc.list_resources(TypeName=_STREAM_TYPE, ResourceModel=model)
    ids = [d["Identifier"] for d in again["ResourceDescriptions"]]
    assert ids == [f"{group}|{stream}"], f"after the refusals the listing returned {ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
