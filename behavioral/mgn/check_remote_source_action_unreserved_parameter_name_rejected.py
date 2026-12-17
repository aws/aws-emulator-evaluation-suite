"""remote-source-action-unreserved-parameter-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remote-source-action-unreserved-parameter-name-rejected"
GROUP = "validation"
SERVICES = ["mgn"]

_RESERVED_PREFIX = "ManagedByAWSApplicationMigrationService-"
_SCRIPT = "#!/bin/sh\nprintf 'pre-check passed\\n'\n"


def _poll(read, done, budget_s: float):
    """``read()`` until ``done`` holds for its value or ``budget_s`` runs out; the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value) or time.monotonic() > deadline:
            return value
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """The ClientError ``call`` raises; an unexpected success raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"expected the create to be refused, it answered {answer!r}")


def _named(mgn, name):
    found, token = [], None
    for _ in range(25):
        page = mgn.list_remote_source_actions(maxResults=100, **({"nextToken": token} if token else {}))
        found.extend(a for a in page["items"] if a.get("name") == name)
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListRemoteSourceActions still returned a nextToken after 25 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """A source action whose Parameter Store parameter lacks the service's reserved name prefix is
    refused with a field error and nothing is created; the same parameter text under the prefix is accepted.
    """
    mgn = ctx.client("mgn")
    ssm = ctx.client("ssm")
    suffix = ctx.unique_name("sim2real-behav-")

    unreserved = suffix
    reserved = _RESERVED_PREFIX + suffix
    for parameter in (unreserved, reserved):
        ssm.put_parameter(
            Name=parameter, Value=_SCRIPT, Type="String", Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
        ctx.on_cleanup(_teardown(lambda p=parameter: ssm.delete_parameter(Name=p), "ParameterNotFound"))

    refused_name = ctx.unique_name("sim2real-behav-mgn-rsa-refused-")
    response = _refused(lambda: mgn.create_remote_source_action(
        name=refused_name, ssmParameterName=unreserved, timeoutSeconds=120, tags={"sim2real": CHECK},
    ))
    error = response["Error"]
    assert error.get("Code") == "ValidationException", (
        f"an unreserved parameter name answered {error.get('Code')!r}, expected ValidationException"
    )
    expected = (
        f"Invalid SSM parameter name '{unreserved}'. The SSM parameter of a remote source action "
        f"must have a name that starts with '{_RESERVED_PREFIX}'"
    )
    assert error.get("Message") == expected, (
        f"the refusal message was {(error.get('Message') or '').replace(unreserved, '<name>')!r}"
    )
    assert response.get("reason") == "FIELD_VALIDATION_FAILED", (
        f"the refusal reason was {response.get('reason')!r}, expected FIELD_VALIDATION_FAILED"
    )
    fields = [(f.get("name"), f.get("message")) for f in response.get("fieldList") or []]
    assert fields == [("ssmParameterName", f"must start with '{_RESERVED_PREFIX}'")], (
        f"the refusal's fieldList was {fields!r}"
    )
    leaked = _named(mgn, refused_name)
    assert leaked == [], f"the refused create still made an action: {leaked!r}"

    # The legal neighbour: the same script under the reserved prefix is accepted.
    accepted_name = ctx.unique_name("sim2real-behav-mgn-rsa-")
    created = mgn.create_remote_source_action(
        name=accepted_name, ssmParameterName=reserved, timeoutSeconds=120, tags={"sim2real": CHECK},
    )
    action_id = created["remoteSourceActionID"]
    ctx.on_cleanup(_teardown(
        lambda aid=action_id: mgn.delete_remote_source_action(remoteSourceActionID=aid),
        "ResourceNotFoundException",
    ))
    assert created.get("ssmParameterName") == reserved, (
        f"the accepted action echoed parameter {created.get('ssmParameterName')!r}"
    )
    left = ctx.time_left()
    listed = _poll(
        lambda: mgn.list_remote_source_actions(filters={"remoteSourceActionIDs": [action_id]})["items"],
        bool, 60 if left is None else max(20, min(60, left - 30)),
    )
    assert [a.get("name") for a in listed] == [accepted_name], (
        f"the accepted action did not list under its own id: {[a.get('name') for a in listed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
