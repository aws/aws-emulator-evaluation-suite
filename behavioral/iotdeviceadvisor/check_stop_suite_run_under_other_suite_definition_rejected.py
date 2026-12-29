"""stop-suite-run-under-other-suite-definition-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "stop-suite-run-under-other-suite-definition-rejected"
GROUP = "state"
SERVICES = ["iotdeviceadvisor"]

_ACTIVE = ("PENDING", "RUNNING", "STOPPING")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control",
      "resource:account-singleton:iotdeviceadvisor-suite-run")
def run(ctx) -> None:
    """A live suite run is addressed only under the suite definition that started it: StopSuiteRun
    under a second definition is refused with ResourceNotFoundException and leaves the run going,
    while the stop under its own definition ends it STOPPED.
    """
    advisor = ctx.client("iotdeviceadvisor")
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_arn = _device_role(ctx, iam)
    thing = ctx.unique_name("sim2real-da-cross-thing-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_undo(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    _attach_certificate(ctx, iot, thing)

    owner = _suite(ctx, advisor, role_arn, "sim2real-da-cross-own-")
    other = _suite(ctx, advisor, role_arn, "sim2real-da-cross-other-")
    assert owner != other, "two suite definitions were given the same id"

    run_id = _start(advisor, owner, thing_arn)["suiteRunId"]
    ctx.on_cleanup(lambda: _finish(advisor, owner, run_id, ctx))
    assert 12 <= len(run_id) <= 36, f"suite run id has length {len(run_id)}, outside 12..36"

    try:
        advisor.stop_suite_run(suiteDefinitionId=other, suiteRunId=run_id)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError("StopSuiteRun accepted a run id under a suite definition that did not start it")
    assert refusal == (
        "ResourceNotFoundException",
        f"Unable to find resource with SuiteDefinitionId: {other} and SuiteRunId: {run_id}",
    ), f"stopping the run under the other suite definition gave {refusal!r}"

    left = advisor.get_suite_run(suiteDefinitionId=owner, suiteRunId=run_id)["status"]
    assert left in ("PENDING", "RUNNING"), f"after the refused stop the run is {left!r}, not still going"

    under_other = advisor.list_suite_runs(suiteDefinitionId=other)["suiteRunsList"]
    assert under_other == [], f"the other suite definition lists {len(under_other)} run(s)"
    under_owner = [r["suiteRunId"] for r in advisor.list_suite_runs(suiteDefinitionId=owner)["suiteRunsList"]]
    assert under_owner == [run_id], f"the owning suite definition lists {len(under_owner)} run id(s), not the one started"

    advisor.stop_suite_run(suiteDefinitionId=owner, suiteRunId=run_id)
    final = _await_end(advisor, owner, run_id, _window(ctx, 400.0))
    assert final == "STOPPED", f"the run stopped under its own suite definition ended {final!r}"


def _start(advisor, suite_id, thing_arn):
    """Start a run with the thing as its device, retrying only while the thing and certificate propagate."""
    config = {"primaryDevice": {"thingArn": thing_arn}}
    pause = 2.0
    for attempt in range(8):
        try:
            return advisor.start_suite_run(suiteDefinitionId=suite_id, suiteRunConfiguration=config,
                                           tags={"sim2real": CHECK})
        except ClientError as exc:
            err = exc.response["Error"]
            pending = {f"Thing does not exist for {thing_arn}",
                       f"No certificates found attached to thing with arn {thing_arn}. "
                       "Certificate arn cannot be null"}
            if err["Code"] != "ValidationException" or err.get("Message") not in pending:
                raise
            if attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _attach_certificate(ctx, iot, thing_name: str) -> None:
    """Attach a new active certificate to the thing; the teardowns detach and then delete it."""
    issued = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = issued["certificateId"], issued["certificateArn"]

    def revoke_and_delete() -> None:
        iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=cert_id, forceDelete=True)

    ctx.on_cleanup(_undo(revoke_and_delete, "ResourceNotFoundException"))
    iot.attach_thing_principal(thingName=thing_name, principal=cert_arn)
    ctx.on_cleanup(_undo(lambda: iot.detach_thing_principal(thingName=thing_name, principal=cert_arn),
                         "ResourceNotFoundException"))


def _suite(ctx, advisor, role_arn: str, prefix: str) -> str:
    """A one-case suite definition that only tries an MQTT connect, deleted at the end."""
    case = {"name": "sim2real-connect", "configuration": {"EXECUTION_TIMEOUT": 300},
            "test": {"id": "MQTT_Connect", "version": "0.0.0"}}
    root = {"configuration": {}, "tests": [{"name": "sim2real-group", "configuration": {}, "tests": [case]}]}
    suite_id = advisor.create_suite_definition(
        suiteDefinitionConfiguration={
            "suiteDefinitionName": ctx.unique_name(prefix),
            "rootGroup": json.dumps(root),
            "devicePermissionRoleArn": role_arn,
            "protocol": "MqttV3_1_1",
            "intendedForQualification": False,
        },
        tags={"sim2real": CHECK},
    )["suiteDefinitionId"]
    ctx.on_cleanup(_undo(lambda: advisor.delete_suite_definition(suiteDefinitionId=suite_id),
                         "ResourceNotFoundException"))
    return suite_id


def _device_role(ctx, iam) -> str:
    """The role Device Advisor assumes to act as the device, scoped to this account's IoT topics."""
    name = ctx.unique_name("sim2real-da-cross-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iotdeviceadvisor.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession"]}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    scope = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{scope}:client/*"},
        {"Effect": "Allow", "Action": "iot:Publish", "Resource": f"{scope}:topic/sim2real/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="as-device", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="as-device"),
                         "NoSuchEntity"))
    return arn


def _window(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(1.0, min(wanted, left - 15.0))


def _await_end(advisor, suite_id, run_id, budget_s: float) -> str:
    """Poll GetSuiteRun until the run is no longer active; raises when the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        status = advisor.get_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)["status"]
        if status not in _ACTIVE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {status!r} after {budget_s:.0f}s")
        time.sleep(2.0)


def _finish(advisor, suite_id, run_id, ctx) -> None:
    """Stop the run if it is still going, then wait for it to end before its suite is deleted."""
    try:
        status = advisor.get_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)["status"]
        if status in ("PENDING", "RUNNING"):
            advisor.stop_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)
        _await_end(advisor, suite_id, run_id, _window(ctx, 300.0))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _undo(action, *gone: str):
    def perform() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return perform


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
