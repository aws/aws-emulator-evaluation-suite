"""list-command-executions-command-and-target-scope-together-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-command-executions-command-and-target-scope-together-rejected"
GROUP = "validation"
SERVICES = ["iot"]

_WINDOW = {"after": "2024-06-01T00:00"}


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
    """ListCommandExecutions scopes to a command or to a thing: each scope alone answers, and
    naming both in one request is refused with ValidationException."""
    iot = ctx.client("iot")

    thing = ctx.unique_name("sim2real-scope-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_undo(lambda: iot.delete_thing(thingName=thing)))

    command_id = ctx.unique_name("sim2real-scopecmd-")
    command_arn = iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        payload={"content": b'{"probe":true}', "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["commandArn"]
    ctx.on_cleanup(_undo(lambda: iot.delete_command(commandId=command_id)))

    by_command = iot.list_command_executions(commandArn=command_arn, startedTimeFilter=_WINDOW)
    assert by_command.get("commandExecutions") == [], (
        f"a command never run listed {by_command.get('commandExecutions')!r}"
    )
    by_thing = iot.list_command_executions(targetArn=thing_arn, startedTimeFilter=_WINDOW)
    assert by_thing.get("commandExecutions") == [], (
        f"a thing never targeted listed {by_thing.get('commandExecutions')!r}"
    )

    refusal = _refused(
        lambda: iot.list_command_executions(
            commandArn=command_arn, targetArn=thing_arn, startedTimeFilter=_WINDOW
        )
    )
    assert refusal == ("ValidationException", "Both 'targetArn' and 'commandArn' parameter values were provided. Only one valid parameter value is accepted."), (
        f"a listing scoped to both a command and a thing was answered {refusal!r}"
    )

    # neither scope was disturbed by the refused request
    assert iot.get_command(commandId=command_id)["commandArn"] == command_arn, "the command no longer reads back"
    assert iot.describe_thing(thingName=thing)["thingArn"] == thing_arn, "the thing no longer reads back"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
