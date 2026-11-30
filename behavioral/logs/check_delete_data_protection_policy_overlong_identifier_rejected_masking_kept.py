"""delete-data-protection-policy-overlong-identifier-rejected-masking-kept."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-data-protection-policy-overlong-identifier-rejected-masking-kept"
GROUP = "validation"
SERVICES = ["logs"]

_EMAIL_IDENTIFIER = "arn:aws:dataprotection::aws:data-identifier/EmailAddress"
_IDENTIFIER_MAX = 2048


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
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _messages(logs, group: str, stream: str) -> list[str]:
    """Every message in the stream, following the forward token until it stops advancing."""
    messages: list[str] = []
    kwargs = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
    for _ in range(20):
        resp = logs.get_log_events(**kwargs)
        messages.extend(e["message"] for e in resp["events"])
        if resp["nextForwardToken"] == kwargs.get("nextToken"):
            return messages
        kwargs["nextToken"] = resp["nextForwardToken"]
    raise AssertionError(f"GetLogEvents kept advancing its token after 20 pages: {messages!r}")


def _write_and_read(logs, group: str, stream: str, marker: str, email: str) -> str:
    """Write one event carrying ``marker`` and ``email``; return it as read back."""
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": f"{marker} contact {email}"}],
    )
    seen: list[str] = []
    for attempt in range(10):
        seen = [m for m in _messages(logs, group, stream) if m.startswith(marker)]
        if seen:
            return seen[0]
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"event {marker!r} never became readable")


def _masked_read(ctx, logs, group: str, stream: str, email: str) -> str:
    """Write fresh events until one reads back masked: a new policy takes effect eventually."""
    last = ""
    for attempt in range(8):
        last = _write_and_read(logs, group, stream, ctx.unique_name("evt-"), email)
        if email not in last:
            return last
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"no event was masked after the policy was put; last read {last!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteDataProtectionPolicy refuses a 2049-character logGroupIdentifier, name or ARN form:
    the policy stays attached and keeps masking new events, while the group's own ARN removes it.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logs-dpid-")
    stream = ctx.unique_name("sim2real-behav-dpid-stream-")
    email = "jane.doe@example.com"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    described = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    arns = [g["logGroupArn"] for g in described if g["logGroupName"] == group]
    assert len(arns) == 1, f"DescribeLogGroups returned {len(arns)} entries for the new group"
    group_arn = arns[0]

    policy = {
        "Name": "mask-email",
        "Version": "2021-06-01",
        "Statement": [
            {"Sid": "find", "DataIdentifier": [_EMAIL_IDENTIFIER],
             "Operation": {"Audit": {"FindingsDestination": {}}}},
            {"Sid": "mask", "DataIdentifier": [_EMAIL_IDENTIFIER],
             "Operation": {"Deidentify": {"MaskConfig": {}}}},
        ],
    }
    logs.put_data_protection_policy(logGroupIdentifier=group, policyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_data_protection_policy(logGroupIdentifier=group),
        "ResourceNotFoundException",
    ))
    first = _masked_read(ctx, logs, group, stream, email)
    assert "contact " in first and "*" in first, f"the masked event read back as {first!r}"

    # A 2049-character name form is judged by the 512-character group-name rule.
    by_name = group + "x" * (_IDENTIFIER_MAX + 1 - len(group))
    got = _refusal(lambda: logs.delete_data_protection_policy(logGroupIdentifier=by_name))
    expected = (
        "InvalidParameterException",
        "Invalid LogGroup or LogStream, both must have length less than or equal to 512.",
    )
    assert got == expected, f"a 2049-character name identifier was refused with {got!r}"

    # A 2049-character ARN form, the group's ARN with its name run long, is not a parsable ARN.
    by_arn = group_arn + "x" * (_IDENTIFIER_MAX + 1 - len(group_arn))
    got = _refusal(lambda: logs.delete_data_protection_policy(logGroupIdentifier=by_arn))
    expected = ("ValidationException", "Could not parse value as a valid ARN.")
    assert got == expected, f"a 2049-character ARN identifier was refused with {got!r}"

    stored = logs.get_data_protection_policy(logGroupIdentifier=group)
    assert json.loads(stored["policyDocument"])["Name"] == "mask-email", (
        f"the policy changed after the refused delete: {stored.get('policyDocument')!r}"
    )
    after = _write_and_read(logs, group, stream, ctx.unique_name("evt-"), email)
    assert email not in after, f"an event written after the refused delete was unmasked: {after!r}"

    logs.delete_data_protection_policy(logGroupIdentifier=group_arn)
    cleared = logs.get_data_protection_policy(logGroupIdentifier=group)
    for attempt in range(10):
        if "policyDocument" not in cleared:
            break
        time.sleep(min(2 ** attempt, 8))
        cleared = logs.get_data_protection_policy(logGroupIdentifier=group)
    assert "policyDocument" not in cleared, (
        f"the policy survived a delete by the group's ARN: {cleared.get('policyDocument')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
