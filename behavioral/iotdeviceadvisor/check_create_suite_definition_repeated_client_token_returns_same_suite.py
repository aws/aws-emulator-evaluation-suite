"""create-suite-definition-repeated-client-token-returns-same-suite."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "create-suite-definition-repeated-client-token-returns-same-suite"
GROUP = "idempotency"
SERVICES = ["iotdeviceadvisor"]

_ID = re.compile(r"^[a-z0-9]{12}$")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateSuiteDefinition repeated with the same clientToken and parameters returns the first
    suite and creates no second one, while a fresh clientToken creates a distinct suite.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_iotdeviceadvisor_CreateSuiteDefinition.html
    """
    da = ctx.client("iotdeviceadvisor")
    iam = ctx.client("iam")
    role_arn = _permission_role(ctx, iam)

    suite_name = ctx.unique_name("sim2real-da-idem-")
    config = {
        "suiteDefinitionName": suite_name,
        "rootGroup": "",
        "devicePermissionRoleArn": role_arn,
        "intendedForQualification": True,
    }
    token = ctx.unique_name("sim2real-tok-")

    first = da.create_suite_definition(suiteDefinitionConfiguration=config, clientToken=token,
                                       tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda sid=first["suiteDefinitionId"]: da.delete_suite_definition(suiteDefinitionId=sid),
        "ResourceNotFoundException"))
    _assert_minted(ctx, first)

    again = da.create_suite_definition(suiteDefinitionConfiguration=config, clientToken=token,
                                       tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda sid=again["suiteDefinitionId"]: da.delete_suite_definition(suiteDefinitionId=sid),
        "ResourceNotFoundException"))

    keys = ("suiteDefinitionId", "suiteDefinitionArn", "suiteDefinitionName")
    differ = [k for k in keys if again.get(k) != first.get(k)]
    assert differ == [], (
        f"a repeat with the same clientToken should answer the first suite; it differs in {differ!r}"
    )
    assert first["suiteDefinitionName"] == suite_name, (
        f"the suite should carry the requested name, got {first['suiteDefinitionName']!r}"
    )

    fresh = da.create_suite_definition(suiteDefinitionConfiguration=config,
                                       clientToken=ctx.unique_name("sim2real-tok-"),
                                       tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda sid=fresh["suiteDefinitionId"]: da.delete_suite_definition(suiteDefinitionId=sid),
        "ResourceNotFoundException"))
    assert fresh["suiteDefinitionId"] != first["suiteDefinitionId"], (
        "a new clientToken with the same parameters should create a distinct suite, it answered "
        "the first suite's id"
    )

    expected = sorted([first["suiteDefinitionId"], fresh["suiteDefinitionId"]])
    listed = _ids_named(ctx, da, suite_name, expected)
    assert listed == expected, (
        f"ListSuiteDefinitions should hold exactly the two suites created under the name, "
        f"got {len(listed)} id(s), matching expected: {listed == expected!r}"
    )
    read = da.get_suite_definition(suiteDefinitionId=first["suiteDefinitionId"])
    assert read["latestVersion"] == "v1", (
        f"the repeated create should leave the suite at version 'v1', got {read['latestVersion']!r}"
    )


def _assert_minted(ctx, created: dict) -> None:
    """The suite id is a 12-character lower-case alphanumeric and the ARN names it."""
    sid, arn = created["suiteDefinitionId"], created["suiteDefinitionArn"]
    assert isinstance(sid, str) and _ID.match(sid), (
        f"the suite id should be 12 lower-case letters or digits, got shape {_shape(sid)!r}"
    )
    want = re.compile(rf"^arn:aws[a-z-]*:iotdeviceadvisor:{re.escape(ctx.region)}:"
                      rf"{re.escape(ctx.account)}:suitedefinition/{re.escape(sid)}$")
    assert isinstance(arn, str) and want.match(arn), (
        f"the suite ARN should name the region, account and suite id, got shape {_shape(arn)!r}"
    )


def _shape(value) -> str:
    """A value with letters and digits masked, so a message shows its form but no identifier."""
    if not isinstance(value, str):
        return type(value).__name__
    return re.sub(r"[0-9]", "9", re.sub(r"[A-Za-z]", "a", value))


def _ids_named(ctx, da, name: str, expected: list) -> list:
    """Sorted ids of the suites listed under ``name``, polled until they equal ``expected``."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        ids, token = [], None
        while True:
            page = da.list_suite_definitions(maxResults=50, **({"nextToken": token} if token else {}))
            ids += [s["suiteDefinitionId"] for s in page.get("suiteDefinitionInformationList", [])
                    if s.get("suiteDefinitionName") == name]
            token = page.get("nextToken")
            if not token:
                break
        ids.sort()
        if ids == expected or time.monotonic() > deadline:
            return ids
        time.sleep(2.0)


def _permission_role(ctx, iam) -> str:
    """A role that Device Advisor may assume, with no permissions of its own."""
    name = ctx.unique_name("sim2real-da-idem-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iotdeviceadvisor.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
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
