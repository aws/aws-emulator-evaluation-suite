"""start-suite-run-unknown-selected-test-id-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.config import Config
from botocore.exceptions import ClientError

CHECK = "start-suite-run-unknown-selected-test-id-rejected"
GROUP = "overly-permissive"
SERVICES = ["iotdeviceadvisor"]

_ACTIVE = ("PENDING", "RUNNING", "STOPPING")
_ID = re.compile(r"^[a-z0-9]{12}$")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control",
      "resource:account-singleton:iotdeviceadvisor-suite-run")
def run(ctx) -> None:
    """StartSuiteRun refuses selectedTestList entries of 11, 12, 36 and 37 characters that name no
    test case of the suite with ValidationException and records no run, while the id the suite
    assigned to its test case starts a run limited to that case.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_iotdeviceadvisor_StartSuiteRun.html
    """
    da = ctx.client("iotdeviceadvisor")
    # The SDK refuses an entry under 12 characters before sending it.
    unchecked = ctx.client("iotdeviceadvisor", config=Config(parameter_validation=False))
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    role_arn = _permission_role(ctx, iam)

    cert = iot.create_keys_and_certificate(setAsActive=False)
    cert_id = cert["certificateId"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_certificate(certificateId=cert_id),
                             "ResourceNotFoundException"))
    device = {"certificateArn": cert["certificateArn"]}

    created = da.create_suite_definition(
        suiteDefinitionConfiguration={
            "suiteDefinitionName": ctx.unique_name("sim2real-da-sel-"),
            "rootGroup": _root_group(),
            "devicePermissionRoleArn": role_arn,
            "devices": [device],
            "intendedForQualification": False,
        },
        tags={"sim2real": CHECK},
    )
    suite_id = created["suiteDefinitionId"]
    ctx.on_cleanup(_teardown(lambda: da.delete_suite_definition(suiteDefinitionId=suite_id),
                             "ResourceNotFoundException"))
    _assert_id("suite id", suite_id)

    stored = da.get_suite_definition(suiteDefinitionId=suite_id)
    case_ids = _case_ids(json.loads(stored["suiteDefinitionConfiguration"]["rootGroup"]))
    assert len(case_ids) == 1, f"the suite should hold one test case id, got {len(case_ids)}"
    case_id = case_ids[0]
    _assert_id("test case id the suite assigned", case_id)

    for length in (11, 12, 36, 37):
        unknown = "z" * length
        assert unknown != case_id
        got = _refusal(ctx, unchecked, suite_id, device, unknown)
        want = ("ValidationException",
                f"Please provide valid test ids. The following test ids are invalid: {unknown}")
        assert got == want, (
            f"a {length}-character test id the suite does not hold should be refused as "
            f"{want!r}, got {got!r}"
        )

    refused_runs = _runs_seen(da, suite_id, _bound(ctx, 15.0))
    assert refused_runs == [], (
        f"the refused starts should record no run over the watch window, got {len(refused_runs)}"
    )

    started = da.start_suite_run(
        suiteDefinitionId=suite_id,
        suiteRunConfiguration={"primaryDevice": device, "selectedTestList": [case_id]},
        tags={"sim2real": CHECK},
    )
    run_id = started["suiteRunId"]
    ctx.on_cleanup(lambda: _stop_and_wait(ctx, da, suite_id, run_id))
    _assert_id("run id", run_id)

    read = da.get_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)
    selected = read["suiteRunConfiguration"].get("selectedTestList")
    assert selected == [case_id], (
        f"the run should be limited to the suite's test case, GetSuiteRun gave {selected!r}"
    )
    listed = _run_ids(da, suite_id, until=[run_id], budget_s=_bound(ctx, 60.0))
    assert listed == [run_id], f"the suite should list exactly the started run, got {len(listed)}"

    final = _stop_and_wait(ctx, da, suite_id, run_id)
    assert final == "STOPPED", f"the stopped run should end STOPPED, it ended {final!r}"


def _refusal(ctx, client, suite_id: str, device: dict, test_id: str):
    """(code, message) of a StartSuiteRun naming ``test_id``; an accepted run is stopped and fails."""
    try:
        resp = client.start_suite_run(
            suiteDefinitionId=suite_id,
            suiteRunConfiguration={"primaryDevice": device, "selectedTestList": [test_id]},
            tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(lambda rid=resp["suiteRunId"]: _stop_and_wait(ctx, client, suite_id, rid))
    raise AssertionError(f"StartSuiteRun naming test id {test_id!r} was accepted")


def _case_ids(group: dict) -> list:
    """Ids of the test cases (leaves carrying a ``test``) in a stored root group."""
    found = []
    for node in group.get("tests", []):
        if "test" in node:
            found.append(node["id"])
        else:
            found += _case_ids(node)
    return found


def _assert_id(what: str, value) -> None:
    """A Device Advisor id is 12 lower-case letters or digits; the message masks the value."""
    shape = (re.sub(r"[0-9]", "9", re.sub(r"[A-Za-z]", "a", value))
             if isinstance(value, str) else type(value).__name__)
    assert isinstance(value, str) and _ID.match(value), (
        f"the {what} should be 12 lower-case letters or digits, got shape {shape!r}"
    )


def _list_runs(da, suite_id: str) -> list:
    """Ids of every run the suite lists, across all pages."""
    ids, token = [], None
    while True:
        page = da.list_suite_runs(suiteDefinitionId=suite_id,
                                  **({"nextToken": token} if token else {}))
        ids += [r["suiteRunId"] for r in page.get("suiteRunsList", [])]
        token = page.get("nextToken")
        if not token:
            return ids


def _runs_seen(da, suite_id: str, window_s: float) -> list:
    """The first non-empty run listing seen within ``window_s``, else an empty list."""
    deadline = time.monotonic() + window_s
    while True:
        ids = _list_runs(da, suite_id)
        if ids or time.monotonic() > deadline:
            return ids
        time.sleep(2.0)


def _run_ids(da, suite_id: str, until: list, budget_s: float) -> list:
    """Ids of the suite's runs, read again until they equal ``until`` or ``budget_s`` passes."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = _list_runs(da, suite_id)
        if ids == until or time.monotonic() > deadline:
            return ids
        time.sleep(2.0)


def _bound(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 30.0))


def _root_group() -> str:
    case = {"name": "sim2real-connect-case", "configuration": {"EXECUTION_TIMEOUT": 300},
            "test": {"id": "MQTT_Connect", "version": "0.0.0"}}
    group = {"name": "sim2real-select-group", "configuration": {}, "tests": [case]}
    return json.dumps({"configuration": {}, "tests": [group]})


def _stop_and_wait(ctx, da, suite_id: str, run_id: str) -> str:
    """Stop a run that is still active and wait until it ends, returning its final status."""
    deadline = time.monotonic() + _bound(ctx, 600.0)
    status = da.get_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)["status"]
    if status in ("PENDING", "RUNNING"):
        da.stop_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)
    while status in _ACTIVE:
        if time.monotonic() > deadline:
            raise AssertionError(f"suite run still {status!r} when the wait deadline passed")
        time.sleep(2.0)
        status = da.get_suite_run(suiteDefinitionId=suite_id, suiteRunId=run_id)["status"]
    return status


def _permission_role(ctx, iam) -> str:
    """A role that Device Advisor may assume to connect as the device under test."""
    name = ctx.unique_name("sim2real-da-sel-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iotdeviceadvisor.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession"]}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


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
