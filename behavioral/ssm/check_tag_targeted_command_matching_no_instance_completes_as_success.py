"""tag-targeted-command-matching-no-instance-completes-as-success."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "tag-targeted-command-matching-no-instance-completes-as-success"
GROUP = "run-command"
SERVICES = ["ssm"]

_OPEN = ("Pending", "InProgress", "Delayed", "Cancelling")


def _command(ssm, command_id):
    """The single ListCommands entry for ``command_id``."""
    found = ssm.list_commands(CommandId=command_id)["Commands"]
    assert len(found) == 1, f"ListCommands by id returned {len(found)} entries: {found!r}"
    return found[0]


def _settle(ssm, command_id, budget_s):
    """Read the command until its status leaves the open states, or fail at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        cmd = _command(ssm, command_id)
        if cmd["Status"] not in _OPEN:
            return cmd
        if time.monotonic() > deadline:
            raise AssertionError(f"command still {cmd['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A command whose tag target resolves to no managed node ends Success (NoInstancesInTag)
    with every count at zero and no invocation, and a later cancel leaves that terminal state.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitor-commands.html
    """
    ssm = ctx.client("ssm")
    tag_value = ctx.unique_name("sim2real-behav-nomatch-")

    sent = ssm.send_command(
        DocumentName="AWS-RunShellScript",
        Targets=[{"Key": "tag:sim2real-behav-target", "Values": [tag_value]}],
        Parameters={"commands": ["echo unreachable"]},
        MaxErrors="0",
        Comment="sim2real tag target with no member",
    )["Command"]
    command_id = sent["CommandId"]
    assert sent["Status"] in ("Pending", "InProgress", "Success"), (
        f"SendCommand reported status {sent['Status']!r}"
    )

    done = _settle(ssm, command_id, min(180.0, ctx.time_left() - 30))
    assert done["Status"] == "Success", (
        f"a tag target with no member must end Success, got {done['Status']!r} "
        f"({done.get('StatusDetails')!r})"
    )
    assert done["StatusDetails"] == "NoInstancesInTag", (
        f"StatusDetails was {done['StatusDetails']!r}, expected 'NoInstancesInTag'"
    )
    counts = {k: done[k] for k in ("TargetCount", "CompletedCount", "ErrorCount",
                                    "DeliveryTimedOutCount")}
    assert counts == {"TargetCount": 0, "CompletedCount": 0, "ErrorCount": 0,
                      "DeliveryTimedOutCount": 0}, f"counts were {counts!r}, expected all zero"
    assert done["MaxErrors"] == "0", f"MaxErrors read back as {done['MaxErrors']!r}"
    assert done["Targets"] == [{"Key": "tag:sim2real-behav-target", "Values": [tag_value]}], (
        f"Targets read back as {done['Targets']!r}"
    )
    assert done["InstanceIds"] == [], f"InstanceIds were {done['InstanceIds']!r}, expected []"

    invocations = ssm.list_command_invocations(CommandId=command_id)["CommandInvocations"]
    assert invocations == [], (
        f"a command reaching no node must have no invocation, got {len(invocations)}"
    )

    # Cancelling a command that already finished is accepted and changes nothing.
    ssm.cancel_command(CommandId=command_id)
    reads = [_command(ssm, command_id)["Status"] for _ in range(3)]
    assert reads == ["Success", "Success", "Success"], (
        f"status after cancelling a finished command read {reads!r}, expected Success throughout"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
