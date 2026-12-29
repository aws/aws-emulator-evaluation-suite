"""start-suite-run-absent-thing-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-suite-run-absent-thing-rejected"
GROUP = "validation"
SERVICES = ["iotdeviceadvisor"]

_ACTIVE = ("PENDING", "RUNNING", "STOPPING")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:iotdeviceadvisor-suite-run")
def run(ctx) -> None:
    """StartSuiteRun refuses a primary device whose thing ARN names no thing with
    ValidationException and records no run; once that thing exists the same request starts a run.
    """
    advisor = ctx.client("iotdeviceadvisor")
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_arn = _advisor_role(ctx, iam)
    suite_id = advisor.create_suite_definition(
        suiteDefinitionConfiguration={
            "suiteDefinitionName": ctx.unique_name("sim2real-da-absent-"),
            "rootGroup": _connect_only_group(),
            "devicePermissionRoleArn": role_arn,
            "protocol": "MqttV3_1_1",
            "intendedForQualification": False,
        },
        tags={"sim2real": CHECK},
    )["suiteDefinitionId"]
    ctx.on_cleanup(_undo(lambda: advisor.delete_suite_definition(suiteDefinitionId=suite_id),
                         "ResourceNotFoundException"))
    assert 12 <= len(suite_id) <= 36, f"suite definition id has length {len(suite_id)}, outside 12..36"

    thing_name = ctx.unique_name("sim2real-da-absent-thing-")
    thing_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:thing/{thing_name}"
    config = {"primaryDevice": {"thingArn": thing_arn}}

    try:
        accepted = advisor.start_suite_run(suiteDefinitionId=suite_id, suiteRunConfiguration=config,
                                           tags={"sim2real": CHECK})
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        rid = accepted["suiteRunId"]
        ctx.on_cleanup(lambda: _finish(advisor, suite_id, rid, ctx))
        raise AssertionError("StartSuiteRun accepted a primary device naming a thing that does not exist")
    assert refusal == ("ValidationException", f"Thing does not exist for {thing_arn}"), (
        f"a primary device naming an absent thing gave {refusal!r}"
    )

    runs = advisor.list_suite_runs(suiteDefinitionId=suite_id)["suiteRunsList"]
    assert runs == [], f"the refused start left {len(runs)} run(s) listed under the suite definition"

    created_arn = iot.create_thing(thingName=thing_name)["thingArn"]
    ctx.on_cleanup(_undo(lambda: iot.delete_thing(thingName=thing_name), "ResourceNotFoundException"))
    assert created_arn == thing_arn, "the created thing's ARN differs from the one the refused request named"
    _attach_certificate(ctx, iot, thing_name)

    started = _start_once_visible(advisor, suite_id, config, thing_arn)
    run_id = started["suiteRunId"]
    ctx.on_cleanup(lambda: _finish(advisor, suite_id, run_id, ctx))
    assert 12 <= len(run_id) <= 36, f"suite run id has length {len(run_id)}, outside 12..36"

    read = advisor.get_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)
    primary = read["suiteRunConfiguration"]["primaryDevice"].get("thingArn")
    assert primary == thing_arn, "GetSuiteRun reports a primary device other than the thing the run was started with"
    listed = [r["suiteRunId"] for r in advisor.list_suite_runs(suiteDefinitionId=suite_id)["suiteRunsList"]]
    assert listed == [run_id], f"ListSuiteRuns should hold only the started run, it holds {len(listed)} id(s)"

    advisor.stop_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)
    final = _await_end(advisor, suite_id, run_id, _window(ctx, 400.0))
    assert final == "STOPPED", f"the stopped run ended {final!r}, not STOPPED"


def _start_once_visible(advisor, suite_id, config, thing_arn):
    """Start the run, retrying only while the new thing and its certificate propagate."""
    delay = 2.0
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
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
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


def _advisor_role(ctx, iam) -> str:
    """A role Device Advisor can assume for the test device, limited to this account's IoT resources."""
    name = ctx.unique_name("sim2real-da-absent-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iotdeviceadvisor.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession"]}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    base = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{base}:client/*"},
        {"Effect": "Allow", "Action": ["iot:Publish", "iot:Receive"], "Resource": f"{base}:topic/sim2real/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="advisor-device", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="advisor-device"),
                         "NoSuchEntity"))
    return arn


def _connect_only_group() -> str:
    case = {"name": "sim2real-connect-case", "configuration": {"EXECUTION_TIMEOUT": 300},
            "test": {"id": "MQTT_Connect", "version": "0.0.0"}}
    group = {"name": "sim2real-connect-only", "configuration": {}, "tests": [case]}
    return json.dumps({"configuration": {}, "tests": [group]})


def _window(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(1.0, min(wanted, left - 15.0))


def _await_end(advisor, suite_id, run_id, budget_s: float) -> str:
    """The run's status once it is no longer active; raises when the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        status = advisor.get_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)["status"]
        if status not in _ACTIVE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {status!r} after {budget_s:.0f}s")
        time.sleep(2.0)


def _finish(advisor, suite_id, run_id, ctx) -> None:
    """Stop a run that is still going and wait for it to end, so its suite definition can go."""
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
