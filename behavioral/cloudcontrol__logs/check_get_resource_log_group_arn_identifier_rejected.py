"""get-resource-log-group-arn-identifier-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-log-group-arn-identifier-rejected"
GROUP = "identifier"
SERVICES = ["cloudcontrol", "logs"]

_TYPE = "AWS::Logs::LogGroup"
_INVALID_ARN = (
    "AWS::Logs::LogGroup Handler returned status FAILED: Invalid resourceArn "
    "(Service: CloudWatchLogs, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>) "
    "(HandlerErrorCode: InvalidRequest, RequestToken: <token>)"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(Error.Code, Error.Message)`` of the refused call; a success raises, naming its answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


def _masked(message):
    """``message`` with its per-request values (ids, attempt count) replaced by placeholders."""
    message = re.sub(r"Request ID: [0-9a-f-]+", "Request ID: <id>", message)
    message = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", message)
    return re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", message)


def _get(cc, identifier):
    return cc.get_resource(TypeName=_TYPE, Identifier=identifier)["ResourceDescription"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A log group's primary identifier is its name: GetResource answers for the name and refuses
    the same live group's ARN with the handler's InvalidRequest, leaving the group readable.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-read.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-ccid-")

    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    rows = [g for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
            if g["logGroupName"] == name]
    assert len(rows) == 1, f"DescribeLogGroups found {len(rows)} groups named {name!r}"
    arn = rows[0]["logGroupArn"]

    # Positive control: the name resolves the group.
    deadline = time.monotonic() + 60
    while True:
        try:
            desc = _get(cc, name)
            break
        except ClientError as exc:
            if time.monotonic() > deadline:
                raise AssertionError(f"GetResource by name never resolved: {exc.response['Error']!r}")
            time.sleep(2)
    assert json.loads(desc["Properties"]).get("LogGroupName") == name, (
        f"GetResource by name reported {desc['Properties']!r}"
    )

    code, message = _refusal(lambda: _get(cc, arn))
    got = (code, _masked(message))
    assert got == ("InvalidRequestException", _INVALID_ARN), (
        f"GetResource with the group's ARN as Identifier answered {got!r}"
    )

    # The refusal changed nothing: the group still resolves by name.
    again = json.loads(_get(cc, name)["Properties"])
    assert again.get("LogGroupName") == name, f"GetResource by name after the refusal: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
