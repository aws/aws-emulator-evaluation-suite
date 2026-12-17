"""create-command-returned-arn-drives-tagging-and-an-execution."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-command-returned-arn-drives-tagging-and-an-execution"
GROUP = "commands"
SERVICES = ["iot"]

EXECUTION_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _converge(read, ready, *, budget_s: float = 30.0):
    """Re-read until ``ready(value)`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no converged read within {budget_s}s; last value {value!r}")
        time.sleep(1.0)


def _listed_command_arns(iot) -> dict:
    """Every command id in the account's AWS-IoT namespace mapped to its ARN, all pages read."""
    found: dict = {}
    for page in iot.get_paginator("list_commands").paginate(namespace="AWS-IoT"):
        for summary in page.get("commands", []):
            found[summary["commandId"]] = summary["commandArn"]
    return found


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateCommand answers with the command's id and ARN; that ARN is the handle GetCommand,
    ListCommands and tagging report, and the one a command execution on a thing is started with.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-create-manage.html
    """
    iot = ctx.client("iot")
    data_host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    jobs_data = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(data_host))

    thing = ctx.unique_name("sim2real-cmdarn-thing-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    command_id = ctx.unique_name("sim2real-cmdarn-")
    created = iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        displayName="arn handle probe",
        payload={"content": b'{"blink": 3}', "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "purpose", "Value": "arn-handle"}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_command(commandId=command_id),
                             "ResourceNotFoundException"))

    expected_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:command/{command_id}"
    assert created["commandId"] == command_id, (
        f"CreateCommand answered commandId {created.get('commandId')!r}, expected the requested id"
    )
    assert created["commandArn"] == expected_arn, (
        f"CreateCommand answered commandArn {created.get('commandArn')!r}, "
        f"expected arn:aws:iot:<region>:<account>:command/<commandId>"
    )
    arn = created["commandArn"]

    got = iot.get_command(commandId=command_id)
    assert (got["commandId"], got["commandArn"]) == (command_id, arn), (
        f"GetCommand reports ({got.get('commandId')!r}, {got.get('commandArn')!r}), "
        f"not the id and ARN CreateCommand returned"
    )
    assert got["displayName"] == "arn handle probe", (
        f"GetCommand reports displayName {got.get('displayName')!r}, expected 'arn handle probe'"
    )

    listed = _converge(lambda: _listed_command_arns(iot), lambda m: command_id in m)
    assert listed[command_id] == arn, (
        f"ListCommands lists the command under ARN {listed[command_id]!r}, not the created ARN"
    )

    tag_set = {(t["Key"], t["Value"]) for t in iot.list_tags_for_resource(resourceArn=arn)["tags"]}
    assert tag_set == {("sim2real", CHECK), ("purpose", "arn-handle")}, (
        f"ListTagsForResource on the created ARN answered {sorted(tag_set)!r}, "
        f"expected the two tags CreateCommand was given"
    )

    started = jobs_data.start_command_execution(
        commandArn=arn, targetArn=thing_arn, executionTimeoutSeconds=10
    )
    execution_id = started.get("executionId")
    assert isinstance(execution_id, str) and EXECUTION_ID.fullmatch(execution_id), (
        f"StartCommandExecution answered executionId {execution_id!r}, expected 1-64 characters "
        f"of letters, digits, '_' or '-'"
    )

    execution = iot.get_command_execution(executionId=execution_id, targetArn=thing_arn)
    assert execution.get("executionId") == execution_id, (
        f"GetCommandExecution reports executionId {execution.get('executionId')!r}, "
        f"not the id StartCommandExecution returned"
    )
    assert execution["commandArn"] == arn, (
        f"the execution names commandArn {execution.get('commandArn')!r}, "
        f"not the ARN CreateCommand returned"
    )
    assert execution["targetArn"] == thing_arn, (
        f"the execution names targetArn {execution.get('targetArn')!r}, not the thing it was started on"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
