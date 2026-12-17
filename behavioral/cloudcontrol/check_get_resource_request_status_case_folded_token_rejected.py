"""get-resource-request-status-case-folded-token-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-request-status-case-folded-token-rejected"
GROUP = "request-token"
SERVICES = ["cloudcontrol"]

GROUP_TYPE = "AWS::Logs::LogGroup"
DONE_STATES = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
REQUEST_TOKEN = re.compile(r"[-A-Za-z0-9+/=]{1,128}")


def _undo(action, *gone_codes):
    """Run ``action`` as teardown; only the listed not-found codes count as already deleted."""

    def runner():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return runner


def _final_event(cc, token, label):
    """Poll GetResourceRequestStatus for ``token`` until the request ends (at most 180 s)."""
    stop = time.monotonic() + 180
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in DONE_STATES:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still unfinished after 180 s: {event!r}")
        time.sleep(2)


def _refused(call):
    """(code, message) of the error ``call`` raises; returning normally fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetResourceRequestStatus resolves only the RequestToken a request answered: the same token
    upper-cased is refused with RequestTokenNotFoundException, while the token as issued resolves.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-manage-requests.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-cc-tokencase-")

    desired = {"LogGroupName": name, "RetentionInDays": 3,
               "Tags": [{"Key": "sim2real", "Value": CHECK}]}
    started = cc.create_resource(TypeName=GROUP_TYPE,
                                 DesiredState=json.dumps(desired))["ProgressEvent"]
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=name),
                         "ResourceNotFoundException"))
    token = started.get("RequestToken")
    assert isinstance(token, str) and REQUEST_TOKEN.fullmatch(token), (
        f"CreateResource answered a RequestToken of {len(str(token))} characters, expected 1 to "
        f"128 characters of letters, digits, '+', '/', '=' or '-'"
    )
    ended = _final_event(cc, token, "log group create")
    assert ended["OperationStatus"] == "SUCCESS", f"the create request ended {ended!r}"

    folded = token.upper()
    assert folded != token, (
        f"the issued token of {len(token)} characters has no lower-case letter to fold"
    )
    # The folded token differs only by case and still has the documented form, so a refusal of
    # it is a lookup miss rather than a validation failure.
    assert folded.lower() == token.lower() and REQUEST_TOKEN.fullmatch(folded), (
        f"the upper-cased token of {len(folded)} characters left the documented RequestToken form"
    )
    got = _refused(lambda: cc.get_resource_request_status(RequestToken=folded))
    expected = ("RequestTokenNotFoundException", f"Request with token {folded} was not found")
    assert got == expected, f"expected {expected!r}, got {got!r}"

    # The issued token still resolves to the same finished request after the refusal.
    again = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
    assert (again.get("Operation"), again.get("OperationStatus"), again.get("Identifier")) == (
        "CREATE", "SUCCESS", name), (
        f"the issued token now resolves to Operation {again.get('Operation')!r}, status "
        f"{again.get('OperationStatus')!r}, or another identifier than the log group created"
    )
    groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
    retention = [g.get("retentionInDays") for g in groups if g["logGroupName"] == name]
    assert retention == [3], f"the native log group reads retention {retention!r}, expected [3]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
