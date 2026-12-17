"""test-invoke-authorizer-mqtt-context-reaches-the-function-as-sent."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-invoke-authorizer-mqtt-context-reaches-the-function-as-sent"
GROUP = "custom-authorizer"
SERVICES = ["iot"]

_HANDLER = '''
import hashlib
import json


def handler(event, context):
    mqtt = (event.get("protocolData") or {}).get("mqtt") or {}
    seen = {
        "username": mqtt.get("username", "ABSENT"),
        "password": mqtt.get("password", "ABSENT"),
        "clientId": mqtt.get("clientId", "ABSENT"),
        "protocols": sorted(event.get("protocols") or []),
    }
    digest = hashlib.sha256(json.dumps(seen, sort_keys=True).encode()).hexdigest()
    arn = context.invoked_function_arn.split(":")
    base = f"arn:aws:iot:{arn[3]}:{arn[4]}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "iot:Connect",
            "Resource": [
                f"{base}:client/{seen['clientId']}",
                f"{base}:topic/username/{seen['username']}",
                f"{base}:topic/password/{seen['password']}",
                f"{base}:topic/protocols/{','.join(seen['protocols'])}",
            ],
        }],
    }
    return {
        "isAuthenticated": True,
        "principalId": digest[:64],
        "disconnectAfterInSeconds": 3600,
        "refreshAfterInSeconds": 600,
        "policyDocuments": [json.dumps(policy)],
    }
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the resource is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while the new role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(8):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=5, MemorySize=128,
                Tags={"sim2real": "iot-authorizer"},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


def _deactivate_and_delete(iot, name: str) -> None:
    iot.update_authorizer(authorizerName=name, status="INACTIVE")
    iot.delete_authorizer(authorizerName=name)


def _expected(username: str, password_b64: str, client_id: str) -> str:
    seen = {"username": username, "password": password_b64, "clientId": client_id,
            "protocols": ["mqtt"]}
    return hashlib.sha256(json.dumps(seen, sort_keys=True).encode()).hexdigest()[:64]


def _resources(answer: dict) -> list:
    docs = answer["policyDocuments"]
    assert len(docs) == 1, f"expected the one policy document the function returned, got {docs!r}"
    return json.loads(docs[0])["Statement"][0]["Resource"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """TestInvokeAuthorizer with mqttContext hands the function the username and client id as
    sent and the password base64-encoded, under protocol mqtt; a client id left out stays absent.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/custom-auth-lambda.html
    """
    iot = ctx.client("iot")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-iotauth-fn-")
    role = ctx.unique_name("sim2real-iotauth-role-")
    authorizer = ctx.unique_name("sim2real-iotauth-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": "iot-authorizer"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.detach_role_policy(RoleName=r, PolicyArn=_BASIC), "NoSuchEntity"))

    ctx.on_cleanup(lambda n=f"/aws/lambda/{fn}": _reap_log_group(logs, n))
    fn_arn = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(
        lambda f=fn: lam.delete_function(FunctionName=f), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    authorizer_arn = iot.create_authorizer(
        authorizerName=authorizer, authorizerFunctionArn=fn_arn, status="ACTIVE",
        signingDisabled=True, tags=[{"Key": "sim2real", "Value": "iot-authorizer"}],
    )["authorizerArn"]
    ctx.on_cleanup(_teardown(
        lambda a=authorizer: _deactivate_and_delete(iot, a), "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn, StatementId="iot-authorizer", Action="lambda:InvokeFunction",
        Principal="iot.amazonaws.com", SourceArn=authorizer_arn, SourceAccount=ctx.account,
    )

    username = ctx.unique_name("user-")
    client_id = ctx.unique_name("client-")
    password = f"pw:{ctx.unique_name('secret-')}".encode()
    password_b64 = base64.b64encode(password).decode()

    full = iot.test_invoke_authorizer(
        authorizerName=authorizer,
        mqttContext={"username": username, "password": password, "clientId": client_id},
    )
    assert full["isAuthenticated"] is True, f"the function's verdict was lost: {full!r}"
    got = _resources(full)
    want = [
        f"arn:aws:iot:{ctx.region}:{ctx.account}:client/{client_id}",
        f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/username/{username}",
        f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/password/{password_b64}",
        f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/protocols/mqtt",
    ]
    assert got == want, f"the function saw {got!r}, expected {want!r}"
    assert full["principalId"] == _expected(username, password_b64, client_id), (
        f"principalId {full['principalId']!r} is not the digest of what was sent"
    )

    no_client = iot.test_invoke_authorizer(
        authorizerName=authorizer, mqttContext={"username": username, "password": password},
    )
    got = _resources(no_client)
    assert got[0] == f"arn:aws:iot:{ctx.region}:{ctx.account}:client/ABSENT", (
        f"with no clientId sent the function saw client resource {got[0]!r}"
    )
    assert no_client["principalId"] == _expected(username, password_b64, "ABSENT"), (
        f"principalId {no_client['principalId']!r} is not the digest of the clientId-less context"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
