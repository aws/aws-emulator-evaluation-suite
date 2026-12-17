"""get-command-before-create-rejected-then-reads-the-created-payload."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'get-command-before-create-rejected-then-reads-the-created-payload'
GROUP = 'command'
SERVICES = ['iot']

_BODY = json.dumps({"valve": "close", "seconds": 30}, sort_keys=True).encode()


def _missing_code(fn):
    """``(code, message)`` the call is refused with; returning normally is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the read should have been refused, it answered {result!r}")


def _listed_ids(iot) -> set:
    found = set()
    for page in iot.get_paginator("list_commands").paginate(namespace="AWS-IoT"):
        found |= {c["commandId"] for c in page["commands"]}
    return found


def _wait_listed(iot, command_id: str, budget_s: float = 60.0) -> set:
    end = time.monotonic() + budget_s
    delay = 1.0
    while True:
        ids = _listed_ids(iot)
        if command_id in ids:
            return ids
        if time.monotonic() > end:
            raise AssertionError(f"ListCommands never showed the created command in {budget_s}s")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _delete_quietly(iot, command_id: str) -> None:
    try:
        iot.delete_command(commandId=command_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """GetCommand resolves only a command CreateCommand made: the id is not found before the create,
    then returns the stored payload bytes, while an unmade neighbouring id stays not found.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-create-manage.html
    """
    iot = ctx.client("iot")
    command_id = ctx.unique_name("sim2real-gcc-")
    neighbour = f"{command_id}-b"

    code, text = _missing_code(lambda: iot.get_command(commandId=command_id))
    assert (code, text.replace(command_id, "<id>")) == (
        "ResourceNotFoundException", "Command <id> cannot be found."
    ), f"GetCommand before CreateCommand answered {code!r}: {text!r}"
    assert command_id not in _listed_ids(iot), "ListCommands lists a command that was never created"

    made = iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        displayName="valve close",
        description="closes the valve for a while",
        payload={"content": _BODY, "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda c=command_id: _delete_quietly(iot, c))
    assert made["commandId"] == command_id, f"CreateCommand answered commandId {made['commandId']!r}"

    got = iot.get_command(commandId=command_id)
    seen = (got["commandId"], got["namespace"], got["displayName"], got["description"],
            got["payload"]["content"], got["payload"]["contentType"])
    want = (command_id, "AWS-IoT", "valve close", "closes the valve for a while",
            _BODY, "application/json")
    assert seen == want, f"GetCommand of the created command read {seen!r}, expected {want!r}"
    assert got["commandArn"] == made["commandArn"], (
        "GetCommand and CreateCommand disagree on the command ARN"
    )
    assert got["commandArn"].endswith(f":{ctx.account}:command/{command_id}"), (
        f"the command ARN does not end with this account's command/{command_id}"
    )

    listed = _wait_listed(iot, command_id)
    assert neighbour not in listed, "ListCommands lists the neighbouring id that was never created"
    code, text = _missing_code(lambda: iot.get_command(commandId=neighbour))
    assert (code, text.replace(neighbour, "<id>")) == (
        "ResourceNotFoundException", "Command <id> cannot be found."
    ), f"GetCommand of the uncreated neighbouring id answered {code!r}: {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
