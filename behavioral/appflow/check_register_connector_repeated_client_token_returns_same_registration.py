"""register-connector-repeated-client-token-returns-same-registration."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-connector-repeated-client-token-returns-same-registration"
GROUP = "idempotency"
SERVICES = ["appflow"]

# AppFlow asks the function for the connector's configuration while registering it.
_HANDLER = """
def handler(event, context):
    return {
        "isSuccess": True,
        "connectorOwner": "sim2real-checks",
        "connectorName": "ledger-source",
        "connectorVersion": "3.1",
        "connectorModes": ["SOURCE"],
        "authenticationConfig": {"isBasicAuthSupported": True},
        "supportedApiVersions": ["v3"],
        "operatorsSupported": ["PROJECTION"],
        "supportedTriggerTypes": ["ONDEMAND"],
    }
"""


def _quiet_on(fn, *codes):
    """Run ``fn`` as a teardown; ``codes`` (not-found only) mean the resource is already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _refusal(fn):
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _connector_function(ctx):
    """A Lambda connector AppFlow may invoke from this account; returns its ARN."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-afreg-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet_on(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-afreg-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("connector.py", _HANDLER)
    # A new role is not assumable by Lambda at once; retry its first use, bounded.
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="connector.handler", Code={"ZipFile": archive.getvalue()}, Timeout=10,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_quiet_on(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(FunctionName=name, StatementId="appflow-invoke",
                       Action="lambda:InvokeFunction", Principal="appflow.amazonaws.com",
                       SourceAccount=ctx.account)
    return arn


def _labelled(appflow, label):
    """ListConnectors entries, all pages, carrying ``label``."""
    found, token = [], None
    while True:
        page = appflow.list_connectors(**({"nextToken": token} if token else {}))
        found += [c for c in page["connectors"] if c.get("connectorLabel") == label]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """RegisterConnector repeated under its client token answers with the same connector and
    registers once; the same input under a new token is a new call, refused as a duplicate label.

    Reference: https://docs.aws.amazon.com/appflow/1.0/APIReference/API_RegisterConnector.html
    """
    appflow = ctx.client("appflow")
    function_arn = _connector_function(ctx)
    label = ctx.unique_name("sim2real-afreg-")
    request = {
        "connectorLabel": label,
        "description": "ledger source connector",
        "connectorProvisioningType": "LAMBDA",
        "connectorProvisioningConfig": {"lambda": {"lambdaArn": function_arn}},
        "clientToken": ctx.unique_name("register-"),
    }
    first = appflow.register_connector(**request)
    ctx.on_cleanup(_quiet_on(
        lambda: appflow.unregister_connector(connectorLabel=label, forceDelete=True),
        "ResourceNotFoundException"))
    pattern = rf"arn:aws[a-z-]*:appflow:{re.escape(ctx.region)}:{ctx.account}:connector/{re.escape(label)}"
    assert re.fullmatch(pattern, first["connectorArn"]), (
        f"connectorArn {first['connectorArn']!r} !~ {pattern!r}"
    )
    registered = appflow.describe_connector(
        connectorType="CustomConnector", connectorLabel=label)["connectorConfiguration"]

    replay = appflow.register_connector(**request)
    assert replay["connectorArn"] == first["connectorArn"], (
        f"the replay answered {replay['connectorArn']!r}, the first call {first['connectorArn']!r}"
    )
    again = appflow.describe_connector(
        connectorType="CustomConnector", connectorLabel=label)["connectorConfiguration"]
    keys = ("connectorLabel", "connectorDescription", "registeredAt", "connectorVersion",
            "connectorProvisioningConfig")
    got = {k: again.get(k) for k in keys}
    want = {k: registered.get(k) for k in keys}
    assert want["connectorDescription"] == "ledger source connector", (
        f"DescribeConnector read {registered!r}"
    )
    assert got == want, f"after the replay DescribeConnector read {got!r}, expected {want!r}"

    fresh = {**request, "clientToken": ctx.unique_name("register-new-")}
    got = _refusal(lambda: appflow.register_connector(**fresh))
    want = ("ConflictException",
            f"Conflict executing request: Connector with label {label} already exists")
    assert got == want, f"the same input under a new token: {got!r}, expected {want!r}"

    listed = _labelled(appflow, label)
    assert [(c.get("connectorType"), c.get("connectorDescription")) for c in listed] == [
        ("CustomConnector", "ledger source connector")], (
        f"ListConnectors entries for this label: {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
