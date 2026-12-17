"""register-connector-reused-client-token-with-changed-input-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-connector-reused-client-token-with-changed-input-rejected"
GROUP = "appflow"
SERVICES = ["appflow"]

# The function answers AppFlow's configuration request for a minimal source connector.
_SOURCE = """
def handler(event, context):
    return {
        "isSuccess": True,
        "connectorOwner": "sim2real-check",
        "connectorName": "sim2real-token-target",
        "connectorVersion": "1.0",
        "connectorModes": ["SOURCE"],
        "authenticationConfig": {"isBasicAuthSupported": True},
        "supportedApiVersions": ["v1"],
        "operatorsSupported": ["PROJECTION"],
        "supportedTriggerTypes": ["ONDEMAND"],
    }
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out.
    """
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(lam, name, role_arn):
    """CreateFunction, retried while the new role is not yet assumable (IAM propagation)."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip(_SOURCE)}, Timeout=10,
                Tags={"sim2real": name},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"role for {name} never became assumable by Lambda")


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """RegisterConnector refuses a reused clientToken carrying a changed description.

    The identical retry returns the same connector, the refused request changes nothing, and a
    fresh token with the changed description registers a new connector.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    appflow = ctx.client("appflow")
    role = ctx.unique_name("sim2real-behav-aftoken-role-")
    function = ctx.unique_name("sim2real-behav-aftoken-fn-")
    label = ctx.unique_name("sim2real-aftoken-")
    second_label = ctx.unique_name("sim2real-aftoken-b-")
    token = str(uuid.uuid4())

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": role}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    fn_arn = _create_function(lam, function, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(
        FunctionName=function, StatementId="appflow-invoke", Action="lambda:InvokeFunction",
        Principal="appflow.amazonaws.com", SourceAccount=ctx.account,
    )

    def register(lbl, description, client_token):
        return appflow.register_connector(
            connectorLabel=lbl, description=description, connectorProvisioningType="LAMBDA",
            connectorProvisioningConfig={"lambda": {"lambdaArn": fn_arn}},
            clientToken=client_token,
        )["connectorArn"]

    ctx.on_cleanup(_teardown(lambda: appflow.unregister_connector(connectorLabel=label),
                             "ResourceNotFoundException"))
    first = register(label, "first issue", token)
    expected_arn = f"arn:{fn_arn.split(':')[1]}:appflow:{ctx.region}:{ctx.account}:connector/{label}"
    assert first == expected_arn, f"RegisterConnector returned {first!r}, want {expected_arn!r}"

    # The identical request under the same token is a retry: the same connector comes back.
    again = register(label, "first issue", token)
    assert again == first, f"identical retry returned {again!r}, first call {first!r}"

    got = _refusal(lambda: register(label, "second issue", token))
    want = ("ConflictException",
            "Conflict executing request: The request body hash values of the idempotency record"
            " and the request do not match or the idempotency record has expired.")
    assert got == want, f"reused token with a changed description: {got!r}, want {want!r}"

    conf = appflow.describe_connector(
        connectorType="CustomConnector", connectorLabel=label)["connectorConfiguration"]
    got = (conf.get("connectorLabel"), conf.get("connectorDescription"),
           conf.get("connectorProvisioningConfig"))
    want = (label, "first issue", {"lambda": {"lambdaArn": fn_arn}})
    assert got == want, f"after the refusal DescribeConnector {got!r}, want {want!r}"

    # Legal neighbour: a new token is a new request, so the changed description registers.
    ctx.on_cleanup(_teardown(lambda: appflow.unregister_connector(connectorLabel=second_label),
                             "ResourceNotFoundException"))
    second = register(second_label, "second issue", str(uuid.uuid4()))
    conf = appflow.describe_connector(
        connectorType="CustomConnector", connectorLabel=second_label)["connectorConfiguration"]
    got = (second.rsplit("/", 1)[-1], conf.get("connectorLabel"), conf.get("connectorDescription"))
    assert got == (second_label, second_label, "second issue"), f"fresh-token connector {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
