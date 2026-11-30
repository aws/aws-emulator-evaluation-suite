"""list-command-executions-started-and-completed-filters-together-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-command-executions-started-and-completed-filters-together-rejected"
GROUP = "validation"
SERVICES = ["iot"]

_FROM = {"after": "2025-01-01T00:00"}


def _refused(fn):
    """(code, message) ``fn`` was refused with; an accepted call raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the listing answered {answer!r}")


def _undo(fn):
    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_it


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListCommandExecutions takes a started-time or a completed-time window: each alone answers,
    and both in one request are refused with ValidationException."""
    iot = ctx.client("iot")

    command_id = ctx.unique_name("sim2real-wincmd-")
    command_arn = iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        payload={"content": b'{"window":1}', "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["commandArn"]
    ctx.on_cleanup(_undo(lambda: iot.delete_command(commandId=command_id)))

    started = iot.list_command_executions(commandArn=command_arn, startedTimeFilter=_FROM)
    assert started.get("commandExecutions") == [], f"started window listed {started.get('commandExecutions')!r}"
    completed = iot.list_command_executions(commandArn=command_arn, completedTimeFilter=_FROM)
    assert completed.get("commandExecutions") == [], (
        f"completed window listed {completed.get('commandExecutions')!r}"
    )

    refusal = _refused(
        lambda: iot.list_command_executions(
            commandArn=command_arn, startedTimeFilter=_FROM, completedTimeFilter=_FROM
        )
    )
    assert refusal == ("ValidationException", "Both 'startedTimeFilter' and 'completedTimeFilter' parameter values were provided. Only one valid parameter value is accepted."), (
        f"a listing with both time windows was answered {refusal!r}"
    )

    assert iot.get_command(commandId=command_id)["commandArn"] == command_arn, "the command no longer reads back"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
