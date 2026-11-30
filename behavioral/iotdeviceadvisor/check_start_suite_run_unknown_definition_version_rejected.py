"""start-suite-run-unknown-definition-version-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-suite-run-unknown-definition-version-rejected"
GROUP = "overly-permissive"
SERVICES = ["iotdeviceadvisor"]

_LIVE = ("PENDING", "RUNNING", "STOPPING")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control",
      "resource:account-singleton:iotdeviceadvisor-suite-run")
def run(ctx) -> None:
    """A suite run pinned to a suite definition version that was never created is refused and
    no run is recorded, while the same request naming the existing version starts a run of it.
    """
    da = ctx.client("iotdeviceadvisor")
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_arn = _device_role(ctx, iam)
    device = _test_device(ctx, iot)

    created = da.create_suite_definition(
        suiteDefinitionConfiguration={
            "suiteDefinitionName": ctx.unique_name("sim2real-da-ver-"),
            "rootGroup": _one_connect_case(),
            "devicePermissionRoleArn": role_arn,
            "devices": [device],
            "protocol": "MqttV3_1_1",
            "intendedForQualification": False,
        },
        tags={"sim2real": CHECK},
    )
    suite_id = created["suiteDefinitionId"]
    ctx.on_cleanup(_teardown(lambda: da.delete_suite_definition(suiteDefinitionId=suite_id),
                             "ResourceNotFoundException"))

    current = da.get_suite_definition(suiteDefinitionId=suite_id)["latestVersion"]
    assert current == "v1", f"a new suite definition should be at version 'v1', got {current!r}"
    unknown = "v7"

    code, message = _refusal(ctx, da, suite_id, {"primaryDevice": device}, unknown)
    assert (code, message) == (
        "ResourceNotFoundException", f"Unable to find resource with SuiteDefinitionId: {suite_id}"
    ), (
        f"starting a run of version {unknown!r} that was never created gave {(code, message)!r}"
    )

    listed = da.list_suite_runs(suiteDefinitionId=suite_id)["suiteRunsList"]
    assert listed == [], f"the refused start should record no run, ListSuiteRuns gave {listed!r}"

    started = da.start_suite_run(suiteDefinitionId=suite_id, suiteDefinitionVersion=current,
                                 suiteRunConfiguration={"primaryDevice": device},
                                 tags={"sim2real": CHECK})
    run_id = started["suiteRunId"]
    ctx.on_cleanup(lambda: _stop_and_drain(da, suite_id, run_id, ctx))

    got = da.get_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)
    assert got["suiteDefinitionVersion"] == current, (
        f"the run should be of version {current!r}, GetSuiteRun gave "
        f"{got.get('suiteDefinitionVersion')!r}"
    )
    runs = [r["suiteRunId"] for r in da.list_suite_runs(suiteDefinitionId=suite_id)["suiteRunsList"]]
    assert runs == [run_id], f"ListSuiteRuns should hold exactly the started run, got {len(runs)} ids"

    da.stop_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)
    final = _wait_terminal(da, suite_id, run_id, _bound(ctx, 480.0))
    assert final == "STOPPED", f"a stopped run should end STOPPED, it ended {final!r}"


def _refusal(ctx, da, suite_id, config, version):
    """(code, message) of a StartSuiteRun AWS should refuse; an accepted start is stopped and fails."""
    try:
        resp = da.start_suite_run(suiteDefinitionId=suite_id, suiteDefinitionVersion=version,
                                  suiteRunConfiguration=config, tags={"sim2real": CHECK})
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(lambda rid=resp["suiteRunId"]: _stop_and_drain(da, suite_id, rid, ctx))
    raise AssertionError(f"StartSuiteRun of version {version!r} was accepted with run fields "
                         f"{sorted(resp)!r}")


def _device_role(ctx, iam) -> str:
    """A role Device Advisor may assume to connect as the test device, scoped to this account."""
    name = ctx.unique_name("sim2real-da-ver-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iotdeviceadvisor.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession"]}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    scope = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{scope}:client/*"},
        {"Effect": "Allow", "Action": ["iot:Publish", "iot:Receive"],
         "Resource": f"{scope}:topic/sim2real/*"},
        {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": f"{scope}:topicfilter/sim2real/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="device", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="device"),
                             "NoSuchEntity"))
    return arn


def _test_device(ctx, iot) -> dict:
    """A thing with an active certificate attached, as the device under test."""
    thing = ctx.unique_name("sim2real-da-ver-thing-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = cert["certificateId"], cert["certificateArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_cert(iot, cert_id), "ResourceNotFoundException"))
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(_teardown(lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn),
                             "ResourceNotFoundException"))
    return {"thingArn": thing_arn, "certificateArn": cert_arn}


def _retire_cert(iot, cert_id) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _one_connect_case() -> str:
    case = {"name": "connect", "configuration": {"EXECUTION_TIMEOUT": 300},
            "test": {"id": "MQTT_Connect", "version": "0.0.0"}}
    return json.dumps({"configuration": {}, "tests": [
        {"name": "sim2real-connect-group", "configuration": {}, "tests": [case]}]})


def _bound(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(1.0, min(want, left - 10.0))


def _wait_terminal(da, suite_id, run_id, budget_s: float) -> str:
    """Poll GetSuiteRun until the run leaves its live states; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        status = da.get_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)["status"]
        if status not in _LIVE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {status!r} after {budget_s:.0f}s")
        time.sleep(2.0)


def _stop_and_drain(da, suite_id, run_id, ctx) -> None:
    """Stop the run if it is still live, then wait for it to end so the suite can be deleted."""
    try:
        status = da.get_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)["status"]
        if status in ("PENDING", "RUNNING"):
            da.stop_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)
        _wait_terminal(da, suite_id, run_id, _bound(ctx, 300.0))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
