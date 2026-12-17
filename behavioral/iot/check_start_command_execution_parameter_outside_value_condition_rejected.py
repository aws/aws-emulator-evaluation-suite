"""start-command-execution-parameter-outside-value-condition-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "start-command-execution-parameter-outside-value-condition-rejected"
GROUP = "validation"
SERVICES = ["iot"]

_TEMPLATE = '{"brightness": "${aws:iot:commandexecution::parameter:level}"}'
_SUBSTITUTION = {"awsJsonSubstitution": {"outputFormat": "JSON"}}
_LOW, _HIGH, _DEFAULT = 20, 80, 50
_EXECUTION_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_LEVEL = {
    "name": "level",
    "type": "INTEGER",
    "defaultValue": {"I": _DEFAULT},
    "valueConditions": [
        {
            "comparisonOperator": "IN_RANGE",
            "operand": {"numberRange": {"min": str(_LOW), "max": str(_HIGH)}},
        }
    ],
}


def _refusal(fn):
    """The (code, message) ``fn`` was refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _gone_ok(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _executions_for(iot, thing_arn, since):
    """Every command execution started on ``thing_arn`` after ``since``, across pages."""
    ids, token = [], None
    while True:
        kwargs = {"targetArn": thing_arn, "startedTimeFilter": {"after": since}}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_command_executions(**kwargs)
        ids.extend(e["executionId"] for e in page.get("commandExecutions", []))
        token = page.get("nextToken")
        if not token:
            return sorted(ids)


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """StartCommandExecution refuses a parameter value just below or above its IN_RANGE condition
    and records no execution; each bound is accepted as sent and an omitted value takes the default.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-create-manage.html
    """
    iot = ctx.client("iot")
    endpoint = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    jobs = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(endpoint))

    command_id = ctx.unique_name("sim2real-dimmer-")
    command_arn = iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        payloadTemplate=_TEMPLATE,
        preprocessor=_SUBSTITUTION,
        mandatoryParameters=[_LEVEL],
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["commandArn"]
    ctx.on_cleanup(_gone_ok(lambda: iot.delete_command(commandId=command_id), "ResourceNotFoundException"))

    thing_name = ctx.unique_name("sim2real-dimmer-thing-")
    # Things take no tags; the attribute marks this one as the check's own.
    thing_arn = iot.create_thing(
        thingName=thing_name, attributePayload={"attributes": {"sim2real": CHECK}}
    )["thingArn"]
    ctx.on_cleanup(_gone_ok(lambda: iot.delete_thing(thingName=thing_name), "ResourceNotFoundException"))

    def start(**extra):
        # An account's first DescribeEndpoint creates its data endpoint, whose name may not
        # resolve yet; wait a bounded while for it to answer.
        for attempt in range(8):
            try:
                return jobs.start_command_execution(
                    commandArn=command_arn, targetArn=thing_arn, executionTimeoutSeconds=5, **extra
                )
            except EndpointConnectionError:
                if attempt == 7:
                    raise
                time.sleep(min(2 ** attempt, 15))
        raise AssertionError("unreachable")

    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)).strftime(
        "%Y-%m-%dT%H:%M"
    )
    unsatisfied = ("ValidationException", "Request does not satisfy value conditions")
    for outside in (_LOW - 1, _HIGH + 1):
        got = _refusal(lambda: start(parameters={"level": {"I": outside}}))
        assert got == unsatisfied, f"level {outside} outside [{_LOW}, {_HIGH}]: got {got!r}"

    def started_id(**extra):
        execution_id = start(**extra).get("executionId")
        assert isinstance(execution_id, str) and _EXECUTION_ID.fullmatch(execution_id), (
            f"executionId is not 1-64 characters of [A-Za-z0-9_-]: {len(execution_id or '')} characters"
        )
        return execution_id

    at_low = started_id(parameters={"level": {"I": _LOW}})
    at_high = started_id(parameters={"level": {"I": _HIGH}})
    defaulted = started_id()
    assert len({at_low, at_high, defaulted}) == 3, "each accepted start must return its own executionId"

    for execution_id, bound in ((at_low, _LOW), (at_high, _HIGH)):
        explicit = iot.get_command_execution(executionId=execution_id, targetArn=thing_arn)
        assert explicit["parameters"] == {"level": {"I": bound}}, (
            f"the boundary value {bound} must be kept as sent: {explicit.get('parameters')!r}"
        )
        assert explicit["commandArn"] == command_arn, f"execution commandArn {explicit.get('commandArn')!r}"

    implicit = iot.get_command_execution(executionId=defaulted, targetArn=thing_arn)
    assert implicit["parameters"] == {"level": {"I": _DEFAULT}}, (
        f"an omitted parameter takes its defaultValue {_DEFAULT}: {implicit.get('parameters')!r}"
    )

    # The refused starts left nothing behind: once the accepted executions are listed, they are
    # the only ones on the thing.
    accepted = {at_low, at_high, defaulted}
    deadline = time.monotonic() + 60
    listed = _executions_for(iot, thing_arn, since)
    while not accepted <= set(listed) and time.monotonic() < deadline:
        time.sleep(2)
        listed = _executions_for(iot, thing_arn, since)
    assert listed == sorted(accepted), (
        f"expected exactly the {len(accepted)} accepted executions on the thing, listed {len(listed)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
