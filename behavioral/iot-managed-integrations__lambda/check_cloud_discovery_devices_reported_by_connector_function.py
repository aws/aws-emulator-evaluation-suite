"""cloud-discovery-devices-reported-by-connector-function."""
from __future__ import annotations

import io
import json
import re
import textwrap
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloud-discovery-devices-reported-by-connector-function"
GROUP = "event-propagation"
SERVICES = ["iot-managed-integrations", "lambda"]

# Managed integrations is served in eu-west-1 and ca-central-1 only; the connector function,
# its secret and the service calls share one of those Regions.
MI_REGION = "eu-west-1"

_CONNECTOR_CODE = """
import os
import time

import boto3


def handler(event, context):
    payload = event.get("payload") or {}
    if payload.get("operationName") == "AWS.ActivateUser":
        return {"header": {"responseCode": 200},
                "payload": {"responseMessage": "activated", "userId": os.environ["END_USER_ID"]}}
    if payload.get("operationName") != "AWS.DiscoverDevices":
        return {"header": {"responseCode": 200}, "payload": {}}
    report = {
        "version": "1.0.0",
        "nodeId": "1",
        "endpoints": [
            {
                "id": "1",
                "deviceTypes": ["On/Off Light"],
                "clusters": [{"id": "0x0006", "revision": 4, "attributes": [{"id": "0x0000"}],
                              "commands": ["0x00", "0x01"], "events": []}],
            }
        ],
    }
    client = boto3.client("iot-managed-integrations")
    event_args = dict(
        ConnectorId=payload["connectorId"],
        Operation="DEVICE_DISCOVERY",
        OperationVersion="1.0",
        StatusCode=200,
        UserId=os.environ["END_USER_ID"],
        DeviceDiscoveryId=payload["deviceDiscoveryId"],
        Message="discovery complete",
        Devices=[
            {
                "ConnectorDeviceId": os.environ["DEVICE_ID"],
                "ConnectorDeviceName": os.environ["DEVICE_NAME"],
                "CapabilityReport": report,
                "DeviceMetadata": {"Brand": "Lumen Works", "Model": "Desk Lamp 2"},
            }
        ],
    )
    # The execution role's policy may still be reaching IAM's readers; retry only its refusal.
    for attempt in range(6):
        try:
            client.send_connector_event(**event_args)
            break
        except client.exceptions.AccessDeniedException:
            if attempt == 5:
                raise
            time.sleep(2 * (attempt + 1))
    return {"header": {"responseCode": 200},
            "payload": {"responseMessage": "discovering " + payload["deviceDiscoveryId"]}}
"""


# Identifier shapes the service model declares for the ids its create and start calls return.
_CONNECTOR_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_ASSOCIATION_ID = re.compile(r"[0-9A-Za-z]{1,64}")
_DISCOVERY_ID = re.compile(r"[A-Za-z0-9]{1,200}")


def _assert_id(value, shape: re.Pattern, what: str) -> None:
    assert isinstance(value, str) and shape.fullmatch(value), (
        f"{what} {value!r} does not match {shape.pattern}"
    )


def _assert_arn(value, pattern: str, what: str) -> None:
    """The ARN a call returned names the resource the check created, in its documented form."""
    _assert_id(value, re.compile(pattern), what)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(code: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("connector.py", textwrap.dedent(code))
    return buf.getvalue()


def _connector_role(ctx, iam) -> str:
    """An execution role whose only permission is reporting connector events."""
    name = ctx.unique_name("sim2real-xsvc-mi-conn-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    _assert_arn(arn, rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", "CreateRole Arn")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iotmanagedintegrations:SendConnectorEvent",
             "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="connector", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="connector"), "NoSuchEntity"))
    return arn


def _create_function(lam, **kwargs) -> None:
    # A role created moments ago is refused until Lambda can assume it; retry only that.
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))


def _wait_active(lam, fn_name: str) -> None:
    deadline = time.monotonic() + 90
    while True:
        state = lam.get_function_configuration(FunctionName=fn_name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"connector function reached state {state!r}"
        assert time.monotonic() < deadline, f"connector function still {state!r} after 90 s"
        time.sleep(1)


def _delete_discovered_things(iot, destination_id: str) -> None:
    """Delete every managed thing the discovery created under the connector destination."""
    things = iot.list_managed_things(ConnectorDestinationIdFilter=destination_id)["Items"]
    for thing in things:
        _teardown(lambda tid=thing["Id"]: iot.delete_managed_thing(Identifier=tid, Force=True),
                  "ResourceNotFoundException")()


@tags("axis:happy-path", "cap:c2", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CLOUD device discovery invokes the connector's function with the discovery's id, and the
    devices that function reports through SendConnectorEvent list under that discovery."""
    iot = ctx.client("iot-managed-integrations", region=MI_REGION)
    lam = ctx.client("lambda", region=MI_REGION)
    sm = ctx.client("secretsmanager", region=MI_REGION)
    iam = ctx.client("iam")
    account = ctx.account

    fn_name = ctx.unique_name("sim2real-xsvc-mi-fn-")
    device_id = ctx.unique_name("lamp-")
    device_name = ctx.unique_name("Hall lamp ")
    end_user = ctx.unique_name("enduser-")

    role_arn = _connector_role(ctx, iam)
    _create_function(
        lam, FunctionName=fn_name, Runtime="python3.13", Handler="connector.handler",
        Role=role_arn, Code={"ZipFile": _zip(_CONNECTOR_CODE)}, Timeout=60, MemorySize=128,
        Environment={"Variables": {"DEVICE_ID": device_id, "DEVICE_NAME": device_name,
                                   "END_USER_ID": end_user}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    _wait_active(lam, fn_name)
    fn_arn = lam.get_function_configuration(FunctionName=fn_name)["FunctionArn"]
    _assert_arn(
        fn_arn,
        rf"arn:[^:]+:lambda:{re.escape(MI_REGION)}:{account}:function:{re.escape(fn_name)}",
        "GetFunctionConfiguration FunctionArn",
    )
    lam.add_permission(
        FunctionName=fn_name, StatementId="managed-integrations-invoke",
        Action="lambda:InvokeFunction", Principal="iotmanagedintegrations.amazonaws.com",
        SourceAccount=account,
    )

    connector_id = iot.create_cloud_connector(
        Name=ctx.unique_name("sim2real-xsvc-conn-"), EndpointConfig={"lambda": {"arn": fn_arn}},
        EndpointType="LAMBDA",
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_cloud_connector(Identifier=connector_id),
                             "ResourceNotFoundException"))
    _assert_id(connector_id, _CONNECTOR_ID, "CreateCloudConnector Id")

    secret_name = ctx.unique_name("sim2real-xsvc-mi-key-")
    secret = sm.create_secret(
        Name=secret_name, SecretString=json.dumps({"apiKey": "k1"}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    secret_arn = secret["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))
    # Secrets Manager appends a hyphen and six random characters to the secret's name.
    _assert_arn(
        secret_arn,
        rf"arn:[^:]+:secretsmanager:{re.escape(MI_REGION)}:{account}:secret:"
        rf"{re.escape(secret_name)}-[A-Za-z0-9]{{6}}",
        "CreateSecret ARN",
    )

    destination_id = iot.create_connector_destination(
        Name=ctx.unique_name("sim2real-xsvc-dest-"), CloudConnectorId=connector_id,
        AuthConfig={"GeneralAuthorization": [{
            "AuthMaterialName": "apikey",
            "SecretsManager": {"arn": secret_arn, "versionId": secret["VersionId"]},
        }]},
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_connector_destination(Identifier=destination_id),
                             "ResourceNotFoundException"))
    _assert_id(destination_id, _CONNECTOR_ID, "CreateConnectorDestination Id")

    association = iot.create_account_association(
        ConnectorDestinationId=destination_id, GeneralAuthorization={"AuthMaterialName": "apikey"},
    )
    association_id = association["AccountAssociationId"]
    ctx.on_cleanup(_teardown(
        lambda: iot.delete_account_association(AccountAssociationId=association_id),
        "ResourceNotFoundException"))
    ctx.on_cleanup(lambda: _delete_discovered_things(iot, destination_id))
    _assert_id(association_id, _ASSOCIATION_ID, "CreateAccountAssociation AccountAssociationId")
    assert association["AssociationState"] == "ASSOCIATION_SUCCEEDED", (
        f"an association whose connector answered ActivateUser is {association['AssociationState']!r}"
    )

    started = iot.start_device_discovery(DiscoveryType="CLOUD", AccountAssociationId=association_id)
    discovery_id = started["Id"]
    _assert_id(discovery_id, _DISCOVERY_ID, "StartDeviceDiscovery Id")

    discovery = _terminal_discovery(iot, discovery_id)
    assert discovery["Status"] == "SUCCEEDED", (
        f"discovery whose connector reported status 200 ended {discovery['Status']!r}"
    )
    assert discovery["DiscoveryType"] == "CLOUD", f"discovery type {discovery['DiscoveryType']!r}"
    assert discovery["AccountAssociationId"] == association_id, (
        f"discovery names association of length {len(discovery['AccountAssociationId'])}, not its own"
    )

    devices = _discovered_devices(iot, discovery_id)
    assert [d["ConnectorDeviceId"] for d in devices] == [device_id], (
        f"discovered device ids {[d['ConnectorDeviceId'] for d in devices]!r}, expected [{device_id!r}]"
    )
    device = devices[0]
    assert device["ConnectorDeviceName"] == device_name, (
        f"device name {device['ConnectorDeviceName']!r}, expected {device_name!r}"
    )
    assert device["DeviceTypes"] == ["On/Off Light"], f"device types {device['DeviceTypes']!r}"
    assert (device.get("Brand"), device.get("Model")) == ("Lumen Works", "Desk Lamp 2"), (
        f"brand and model {(device.get('Brand'), device.get('Model'))!r} from DeviceMetadata"
    )
    assert device["Modification"] == "DISCOVERED", f"modification {device['Modification']!r}"
    expected_material = f"CLOUD:{discovery_id}:{device_id}"
    assert device["AuthenticationMaterial"] == expected_material, (
        f"authentication material {device['AuthenticationMaterial']!r}, expected {expected_material!r}"
    )


def _discovered_devices(iot, discovery_id: str) -> list:
    """Every device listed under the discovery, read until the reported list is visible."""
    deadline = time.monotonic() + 60
    while True:
        pages = iot.get_paginator("list_discovered_devices").paginate(Identifier=discovery_id)
        devices = [d for page in pages for d in page["Items"]]
        if devices or time.monotonic() > deadline:
            return devices
        time.sleep(2)


def _terminal_discovery(iot, discovery_id: str) -> dict:
    """GetDeviceDiscovery once the discovery has left RUNNING."""
    deadline = time.monotonic() + 180
    while True:
        got = iot.get_device_discovery(Identifier=discovery_id)
        if got["Status"] != "RUNNING":
            return got
        assert time.monotonic() < deadline, "discovery still RUNNING after 180 s"
        time.sleep(2)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
