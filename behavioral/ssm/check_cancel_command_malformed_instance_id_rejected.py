"""cancel-command-malformed-instance-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-command-malformed-instance-id-rejected"
GROUP = "run-command"
SERVICES = ["ssm"]

_PATTERN_MESSAGE = (
    "1 validation error detected: Value '[{bad}]' at 'instanceIds' failed to satisfy constraint: "
    "Member must satisfy constraint: [Member must have length less than or equal to 20, "
    "Member must have length greater than or equal to 10, "
    "Member must satisfy regular expression pattern: (^i-(\\w{{8}}|\\w{{17}})$)|(^mi-\\w{{17}}$), "
    "Member must not be null]"
)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` draws; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _record(ssm, command_id: str) -> tuple:
    """The command's status, detail and counters as ListCommands reports them."""
    listed = ssm.list_commands(CommandId=command_id)["Commands"]
    assert len(listed) == 1, f"ListCommands by id returned {len(listed)} commands, expected 1"
    c = listed[0]
    return c["Status"], c["StatusDetails"], c["TargetCount"], c["CompletedCount"], c["ErrorCount"]


def _settled(ctx, ssm, command_id: str) -> tuple:
    """Polls ListCommands until the command leaves Pending/InProgress; raises at the deadline."""
    deadline = time.monotonic() + min(120.0, ctx.time_left() - 30)
    while True:
        got = _record(ssm, command_id)
        if got[0] not in ("Pending", "InProgress", "Cancelling"):
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"the command did not settle; last ListCommands record {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CancelCommand refuses an instance id outside the i-/mi- pattern with a ValidationException;
    the unmatched command settles at Success/NoInstancesInTag, and an accepted cancel of it, with a
    well-formed id or none, leaves that record unchanged.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_CancelCommand.html
    """
    ssm = ctx.client("ssm")
    selector = ctx.unique_name("cxl-tag-")
    # The tag key is unique to this run, so the command resolves to no managed node at all.
    sent = ssm.send_command(
        DocumentName="AWS-RunShellScript",
        Parameters={"commands": ["true"]},
        Targets=[{"Key": f"tag:{selector}", "Values": ["unmatched"]}],
        Comment="cancel validation",
    )["Command"]
    command_id = sent["CommandId"]
    ctx.on_cleanup(lambda: ssm.cancel_command(CommandId=command_id))
    assert sent["TargetCount"] == 0, f"the tag selector matched {sent['TargetCount']} node(s), expected 0"

    for bad in ("node-7", "i-12345"):
        got = _refusal(lambda b=bad: ssm.cancel_command(CommandId=command_id, InstanceIds=[b]))
        assert got == ("ValidationException", _PATTERN_MESSAGE.format(bad=bad)), (
            f"CancelCommand with instance id {bad!r} answered {got!r}"
        )

    expected = ("Success", "NoInstancesInTag", 0, 0, 0)
    settled = _settled(ctx, ssm, command_id)
    assert settled == expected, (
        f"after two refused cancels the unmatched command settled as {settled!r}, expected {expected!r}"
    )

    ssm.cancel_command(CommandId=command_id, InstanceIds=["i-0123456789abcdef0"])
    ssm.cancel_command(CommandId=command_id)
    after = _record(ssm, command_id)
    assert after == expected, (
        f"accepted cancels of the settled command changed its record to {after!r}, expected {expected!r}"
    )
    invocations = ssm.list_command_invocations(CommandId=command_id)["CommandInvocations"]
    assert invocations == [], f"the unmatched command lists {len(invocations)} invocation(s), expected 0"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
