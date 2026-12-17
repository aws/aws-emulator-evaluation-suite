"""update-connector-profile-repeated-client-token-applies-once."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-connector-profile-repeated-client-token-applies-once"
GROUP = "idempotency"
SERVICES = ["appflow"]

# One answer for every request AppFlow sends the connector: configuration and credential checks.
_FUNCTION_SOURCE = """
def handler(event, context):
    return {
        "isSuccess": True,
        "connectorOwner": "sim2real-checks",
        "connectorName": "billing-source",
        "connectorVersion": "1.4",
        "connectorModes": ["SOURCE"],
        "authenticationConfig": {"isBasicAuthSupported": True},
        "supportedApiVersions": ["v1"],
        "operatorsSupported": ["PROJECTION"],
        "supportedTriggerTypes": ["ONDEMAND"],
    }
"""


def _teardown(undo, *gone_codes):
    """Wrap ``undo`` for ctx.on_cleanup; any code but the resource's not-found ones raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} not settled absent within {budget_s}s")
            time.sleep(interval_s)


def _custom_connector(ctx, appflow):
    """Registers a connector on a function of this check's own; returns the connector label."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-afcpu-role-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(doc),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    function = ctx.unique_name("sim2real-afcpu-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("billing.py", _FUNCTION_SOURCE)
    for attempt in range(8):  # retry while the new role is not yet assumable
        try:
            function_arn = lam.create_function(
                FunctionName=function, Runtime="python3.13", Role=role_arn,
                Handler="billing.handler", Code={"ZipFile": blob.getvalue()}, Timeout=10,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(FunctionName=function, StatementId="appflow-connector",
                       Action="lambda:InvokeFunction", Principal="appflow.amazonaws.com",
                       SourceAccount=ctx.account)
    label = ctx.unique_name("sim2real-afcpu-conn-")
    appflow.register_connector(
        connectorLabel=label, connectorProvisioningType="LAMBDA",
        connectorProvisioningConfig={"lambda": {"lambdaArn": function_arn}})
    ctx.on_cleanup(_teardown(
        lambda: appflow.unregister_connector(connectorLabel=label, forceDelete=True),
        "ResourceNotFoundException"))
    return label


def _config(username):
    return {
        "connectorProfileProperties": {"CustomConnector": {"profileProperties": {}}},
        "connectorProfileCredentials": {"CustomConnector": {
            "authenticationType": "BASIC",
            "basic": {"username": username, "password": "placeholder-pass-7"}}},
    }


def _profile(appflow, name):
    details = appflow.describe_connector_profiles(
        connectorProfileNames=[name])["connectorProfileDetails"]
    assert len(details) == 1, f"DescribeConnectorProfiles for {name!r} answered {details!r}"
    return details[0]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateConnectorProfile repeated with its client token and identical input is applied once:
    the replay answers alike and leaves lastUpdatedAt as is; a new token applies it again.

    Reference: https://docs.aws.amazon.com/appflow/1.0/APIReference/API_UpdateConnectorProfile.html
    """
    appflow = ctx.client("appflow")
    label = _custom_connector(ctx, appflow)
    name = ctx.unique_name("sim2real-afcpu-")
    created = appflow.create_connector_profile(
        connectorProfileName=name, connectorType="CustomConnector", connectorLabel=label,
        connectionMode="Public", connectorProfileConfig=_config("billing-reader"))
    ctx.on_cleanup(_teardown(
        lambda: appflow.delete_connector_profile(connectorProfileName=name, forceDelete=True),
        "ResourceNotFoundException"))
    original = _profile(appflow, name)

    update = {"connectorProfileName": name, "connectionMode": "Public",
              "connectorProfileConfig": _config("billing-auditor"),
              "clientToken": ctx.unique_name("profile-update-")}
    first = appflow.update_connector_profile(**update)
    assert first["connectorProfileArn"] == created["connectorProfileArn"], (
        f"UpdateConnectorProfile answered {first['connectorProfileArn']!r}, "
        f"the create {created['connectorProfileArn']!r}"
    )
    applied = _profile(appflow, name)
    assert applied["lastUpdatedAt"] > original["lastUpdatedAt"], (
        f"the update left lastUpdatedAt at {applied['lastUpdatedAt']!r} "
        f"(was {original['lastUpdatedAt']!r})"
    )

    replay = appflow.update_connector_profile(**update)
    assert replay["connectorProfileArn"] == first["connectorProfileArn"], (
        f"the replay answered {replay['connectorProfileArn']!r}, not {first['connectorProfileArn']!r}"
    )
    keys = ("connectorProfileArn", "connectionMode", "credentialsArn", "createdAt",
            "lastUpdatedAt")
    after_replay = _profile(appflow, name)
    got = {k: after_replay.get(k) for k in keys}
    want = {k: applied.get(k) for k in keys}
    assert got == want, f"the same-token replay changed the profile: {got!r}, expected {want!r}"

    # Under a fresh token the identical input is a new call and is applied once more.
    appflow.update_connector_profile(**{**update, "clientToken": ctx.unique_name("profile-redo-")})
    reapplied = _profile(appflow, name)
    assert reapplied["lastUpdatedAt"] > applied["lastUpdatedAt"], (
        f"a fresh-token update left lastUpdatedAt at {reapplied['lastUpdatedAt']!r} "
        f"(was {applied['lastUpdatedAt']!r})"
    )
    assert reapplied["createdAt"] == original["createdAt"], (
        f"updates moved createdAt from {original['createdAt']!r} to {reapplied['createdAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
