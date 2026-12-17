"""create-dynamic-command-without-preprocessor-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-dynamic-command-without-preprocessor-rejected"
GROUP = "commands"
SERVICES = ["iot"]

_TEMPLATE = '{"fan": "${aws:iot:commandexecution::parameter:speed}"}'
_PARAMS = [{"name": "speed", "defaultValue": {"S": "low"}}]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _drop_command(iot, command_id):
    try:
        iot.delete_command(commandId=command_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A dynamic command needs a preprocessor beside its payloadTemplate: CreateCommand without one
    is refused and leaves no command, and adding awsJsonSubstitution creates it as sent.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_CreateCommand.html
    """
    iot = ctx.client("iot")
    refused_id = ctx.unique_name("sim2real-dyncmd-x-")
    control_id = ctx.unique_name("sim2real-dyncmd-ok-")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    try:
        got = iot.create_command(
            commandId=refused_id, namespace="AWS-IoT", payloadTemplate=_TEMPLATE,
            mandatoryParameters=_PARAMS, tags=labels,
        )
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(lambda c=refused_id: _drop_command(iot, c))
        raise AssertionError(f"a dynamic command without a preprocessor was accepted: {got!r}")
    expected = (
        "ValidationException",
        "both 'payloadTemplate' and 'preprocessor' must be set to use dynamic commands.",
    )
    assert err == expected, f"CreateCommand without preprocessor answered {err!r}"

    missing = _refusal(lambda: iot.get_command(commandId=refused_id))
    assert missing == ("ResourceNotFoundException", f"Command {refused_id} cannot be found."), (
        f"GetCommand on the refused command id answered {missing!r}"
    )

    iot.create_command(
        commandId=control_id, namespace="AWS-IoT", payloadTemplate=_TEMPLATE,
        mandatoryParameters=_PARAMS, preprocessor={"awsJsonSubstitution": {"outputFormat": "JSON"}},
        tags=labels,
    )
    ctx.on_cleanup(lambda c=control_id: _drop_command(iot, c))

    read = iot.get_command(commandId=control_id)
    assert read.get("payloadTemplate") == _TEMPLATE, (
        f"payloadTemplate reads back as {read.get('payloadTemplate')!r}"
    )
    assert read.get("preprocessor") == {"awsJsonSubstitution": {"outputFormat": "JSON"}}, (
        f"preprocessor reads back as {read.get('preprocessor')!r}"
    )
    params = [(p["name"], p.get("defaultValue")) for p in read["mandatoryParameters"]]
    assert params == [("speed", {"S": "low"})], f"mandatoryParameters read back as {params!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
