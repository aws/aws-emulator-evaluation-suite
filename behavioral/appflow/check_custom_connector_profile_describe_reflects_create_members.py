"""custom-connector-profile-describe-reflects-create-members."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-connector-profile-describe-reflects-create-members"
GROUP = "relation"
SERVICES = ["appflow"]

# Answers AppFlow's configuration and credential-validation requests alike with success.
_SOURCE = """
def handler(event, context):
    return {
        "isSuccess": True,
        "connectorOwner": "sim2real-checks",
        "connectorName": "inventory-source",
        "connectorVersion": "2.0",
        "connectorModes": ["SOURCE"],
        "authenticationConfig": {"isBasicAuthSupported": True},
        "supportedApiVersions": ["v2"],
        "operatorsSupported": ["PROJECTION"],
        "supportedTriggerTypes": ["ONDEMAND"],
    }
"""


def _cleanup(fn, *not_found):
    """A teardown for ``fn``; only the ``not_found`` codes are taken as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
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
                raise AssertionError(f"{name} was still recreated after {budget_s}s")
            time.sleep(interval_s)


def _registered_connector(ctx, appflow):
    """A custom connector backed by the check's own function; returns its label."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-afprof-role-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-afprof-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w") as zf:
        zf.writestr("main.py", _SOURCE)
    for attempt in range(8):  # the role may not be assumable yet
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": payload.getvalue()}, Timeout=10,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_cleanup(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(FunctionName=fn, StatementId="appflow", Action="lambda:InvokeFunction",
                       Principal="appflow.amazonaws.com", SourceAccount=ctx.account)
    label = ctx.unique_name("sim2real-afprof-conn-")
    appflow.register_connector(
        connectorLabel=label, connectorProvisioningType="LAMBDA",
        connectorProvisioningConfig={"lambda": {"lambdaArn": fn_arn}})
    ctx.on_cleanup(_cleanup(
        lambda: appflow.unregister_connector(connectorLabel=label, forceDelete=True),
        "ResourceNotFoundException"))
    return label


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A custom connector profile reads back from DescribeConnectorProfiles with the name, type,
    label and connection mode CreateConnectorProfile set, under the ARN the create returned.

    Reference: https://docs.aws.amazon.com/appflow/1.0/APIReference/API_CreateConnectorProfile.html
    """
    appflow = ctx.client("appflow")
    label = _registered_connector(ctx, appflow)
    profile = ctx.unique_name("sim2real-afprof-")
    created = appflow.create_connector_profile(
        connectorProfileName=profile, connectorType="CustomConnector", connectorLabel=label,
        connectionMode="Public",
        connectorProfileConfig={
            "connectorProfileProperties": {"CustomConnector": {"profileProperties": {}}},
            "connectorProfileCredentials": {"CustomConnector": {
                "authenticationType": "BASIC",
                "basic": {"username": "inventory-reader", "password": "not-a-real-secret-1"}}},
        })
    ctx.on_cleanup(_cleanup(
        lambda: appflow.delete_connector_profile(connectorProfileName=profile, forceDelete=True),
        "ResourceNotFoundException"))
    pattern = (rf"arn:aws[a-z-]*:appflow:{re.escape(ctx.region)}:{ctx.account}:"
               rf"connectorprofile/{re.escape(profile)}")
    assert re.fullmatch(pattern, created["connectorProfileArn"]), (
        f"connectorProfileArn {created['connectorProfileArn']!r} !~ {pattern!r}"
    )

    details = appflow.describe_connector_profiles(
        connectorProfileNames=[profile])["connectorProfileDetails"]
    assert len(details) == 1, f"DescribeConnectorProfiles for one name answered {details!r}"
    got = {k: details[0].get(k) for k in (
        "connectorProfileArn", "connectorProfileName", "connectorType", "connectorLabel",
        "connectionMode")}
    want = {"connectorProfileArn": created["connectorProfileArn"],
            "connectorProfileName": profile, "connectorType": "CustomConnector",
            "connectorLabel": label, "connectionMode": "Public"}
    assert got == want, f"DescribeConnectorProfiles read {got!r}, expected {want!r}"
    # The credentials are kept in Secrets Manager, never echoed back.
    secret = details[0].get("credentialsArn", "")
    assert re.fullmatch(rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{ctx.account}"
                        r":secret:appflow!.+", secret), f"credentialsArn read {secret!r}"
    assert "connectorProfileCredentials" not in details[0], (
        f"the profile echoed its credentials: {sorted(details[0])!r}"
    )
    assert details[0]["createdAt"] == details[0]["lastUpdatedAt"], (
        f"a profile never updated reads createdAt {details[0]['createdAt']!r} and lastUpdatedAt "
        f"{details[0]['lastUpdatedAt']!r}"
    )

    # The connector-type filter finds the same profile under the custom connector's label.
    by_label = []
    token = None
    while True:
        page = appflow.describe_connector_profiles(
            connectorType="CustomConnector", connectorLabel=label,
            **({"nextToken": token} if token else {}))
        by_label += [d["connectorProfileName"] for d in page["connectorProfileDetails"]]
        token = page.get("nextToken")
        if not token:
            break
    assert by_label == [profile], f"profiles listed under this connector label: {by_label!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
