"""pre-provisioning-hook-denial-rejected-and-an-allowed-device-registers."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import queue
import re
import shutil
import socket
import ssl
import tempfile
import time
import zipfile

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "pre-provisioning-hook-denial-rejected-and-an-allowed-device-registers"
GROUP = "fleet-provisioning"
SERVICES = ["iot", "lambda"]

_TAG = {"Key": "sim2real", "Value": "preprov-hook-denial"}

# The hook allows a device only when its serial number does not start with "deny".
_HOOK_SRC = """
def handler(event, context):
    serial = (event.get("parameters") or {}).get("SerialNumber", "")
    if serial.startswith("deny"):
        return {"allowProvisioning": False}
    return {"allowProvisioning": True, "parameterOverrides": {"Gate": "passed"}}
"""

# The hook runs with no permissions at all, so it writes no log group.
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_IOT_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_ROLE_NOT_ASSUMABLE = "The role defined for the function cannot be assumed by Lambda."


_INLINE_DOCUMENTS = {
    "AWSIoTThingsRegistration": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "iot:AddThingToThingGroup",
                    "iot:AttachPolicy",
                    "iot:AttachPrincipalPolicy",
                    "iot:AttachThingPrincipal",
                    "iot:CreateCertificateFromCsr",
                    "iot:CreatePolicy",
                    "iot:CreateThing",
                    "iot:DescribeCertificate",
                    "iot:DescribeThing",
                    "iot:DescribeThingGroup",
                    "iot:DescribeThingType",
                    "iot:DetachPolicy",
                    "iot:DetachThingPrincipal",
                    "iot:GetPolicy",
                    "iot:ListAttachedPolicies",
                    "iot:ListPolicyPrincipals",
                    "iot:ListPrincipalPolicies",
                    "iot:ListPrincipalThings",
                    "iot:ListTargetsForPolicy",
                    "iot:ListThingGroupsForThing",
                    "iot:ListThingPrincipals",
                    "iot:RegisterCertificate",
                    "iot:RegisterThing",
                    "iot:RemoveThingFromThingGroup",
                    "iot:UpdateCertificate",
                    "iot:UpdateThing",
                    "iot:UpdateThingGroupsForThing",
                    "iot:AddThingToBillingGroup",
                    "iot:DescribeBillingGroup",
                    "iot:RemoveThingFromBillingGroup"
                ],
                "Resource": [
                    "*"
                ]
            }
        ]
    }
}


def _inline_document(ctx, name: str) -> str:
    """The statements of the AWS-managed policy `name`, as an inline policy document."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps(_INLINE_DOCUMENTS[name]).replace("arn:aws:", f"arn:{partition}:")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 1.0,
                    budget_s: float = 20.0) -> None:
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


def _zip_source(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hook.py", source)
    return buf.getvalue()


def _make_role(ctx, iam, prefix: str, trust: dict, managed_arn: str | None) -> str:
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if managed_arn is None:
        return arn
    iam.put_role_policy(RoleName=name, PolicyName=managed_arn,
                        PolicyDocument=_inline_document(ctx, managed_arn))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName=managed_arn), "NoSuchEntity"
    ))
    return arn


def _create_hook(ctx, lam, logs, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-pphook-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="hook.handler",
                Code={"ZipFile": _zip_source(_HOOK_SRC)}, Timeout=5, MemorySize=128,
                Tags={_TAG["Key"]: _TAG["Value"]},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err["Message"] != _ROLE_NOT_ASSUMABLE:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _create_template(iot, name: str, body: str, role_arn: str, hook_arn: str) -> str:
    """CreateProvisioningTemplate, retrying only while IoT cannot yet assume the new role."""
    for attempt in range(10):
        try:
            return iot.create_provisioning_template(
                templateName=name, templateBody=body, provisioningRoleArn=role_arn, enabled=True,
                preProvisioningHook={"targetArn": hook_arn, "payloadVersion": "2020-04-01"},
                tags=[_TAG],
            )["templateArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


class _Device:
    """One MQTT session over mutual TLS that sends requests and reads their replies in order."""

    def __init__(self, client_id: str):
        import paho.mqtt.client as mqtt
        self.replies: queue.Queue = queue.Queue()
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
        self.acked: set = set()
        self.client.on_message = lambda _c, _u, msg: self.replies.put((msg.topic, msg.payload))
        self.client.on_subscribe = lambda _c, _u, mid, _codes, _props: self.acked.add(mid)

    def connect(self, host: str, port: int, cert_file: str, key_file: str) -> None:
        self.client.tls_set(cert_reqs=ssl.CERT_NONE, certfile=cert_file, keyfile=key_file)
        self.client.tls_insecure_set(True)
        # An account's data endpoint can take a few minutes to resolve after it is first described.
        for attempt in range(10):
            try:
                socket.getaddrinfo(host, port)
                break
            except socket.gaierror:
                if attempt == 9:
                    raise AssertionError(f"data endpoint {host!r} did not resolve") from None
                time.sleep(min(2 ** attempt, 60))
        self.client.connect(host, port, keepalive=30)
        self.client.loop_start()
        deadline = time.monotonic() + 20
        while not self.client.is_connected():
            if time.monotonic() > deadline:
                raise AssertionError(f"MQTT session to {host}:{port} not established in 20 s")
            time.sleep(0.2)

    def listen(self, *topics: str) -> None:
        import paho.mqtt.client as mqtt
        mids = set()
        for topic in topics:
            rc, mid = self.client.subscribe(topic, qos=1)
            assert rc == mqtt.MQTT_ERR_SUCCESS, f"SUBSCRIBE {topic!r} returned rc={rc!r}"
            mids.add(mid)
        deadline = time.monotonic() + 15
        while not mids <= self.acked:
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(mids - self.acked)} SUBSCRIBE(s) unacknowledged after 15 s")
            time.sleep(0.2)

    def ask(self, topic: str, payload: dict, timeout_s: float = 30.0) -> tuple[str, dict]:
        self.client.publish(topic, json.dumps(payload), qos=1)
        try:
            got_topic, raw = self.replies.get(timeout=timeout_s)
        except queue.Empty:
            raise AssertionError(f"no reply to {topic!r} within {timeout_s}s") from None
        return got_topic, json.loads(raw)

    def close(self) -> None:
        self.client.disconnect()
        self.client.loop_stop()


def _retire_cert(iot, cert_id: str) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _retire_thing(iot, thing: str, cert_arn: str) -> None:
    try:
        iot.detach_thing_principal(thingName=thing, principal=cert_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    iot.delete_thing(thingName=thing)


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:native", "plane:data")
def run(ctx) -> None:
    """RegisterThing proceeds only when the pre-provisioning hook answers allowProvisioning true:
    a device the hook declines is rejected over MQTT and no thing is created, while a device the
    same hook allows through the same template and claim is registered.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/pre-provisioning-hook.html
    """
    missing = [m for m in ("paho",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    iot = ctx.client("iot")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    exec_role = _make_role(ctx, iam, "sim2real-xsvc-ppdeny-exec-", _LAMBDA_TRUST, None)
    prov_role = _make_role(ctx, iam, "sim2real-xsvc-ppdeny-prov-", _IOT_TRUST,
                           "AWSIoTThingsRegistration")
    hook_arn = _create_hook(ctx, lam, logs, exec_role)

    template = ctx.unique_name("sim2real-xsvc-ppdeny-")
    lam.add_permission(
        FunctionName=hook_arn, StatementId="iot-pre-provisioning", Action="lambda:InvokeFunction",
        Principal="iot.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:{hook_arn.split(':')[1]}:iot:{ctx.region}:{ctx.account}:provisioningtemplate/{template}",
    )
    body = json.dumps({
        "Parameters": {"SerialNumber": {"Type": "String"}, "Gate": {"Type": "String"}},
        "Resources": {
            "certificate": {
                "Type": "AWS::IoT::Certificate",
                "Properties": {"CertificateId": {"Ref": "AWS::IoT::Certificate::Id"}, "Status": "Active"},
            },
            "thing": {
                "Type": "AWS::IoT::Thing",
                "Properties": {
                    "ThingName": {"Fn::Join": ["", ["sim2real-xsvc-gate-", {"Ref": "SerialNumber"}]]},
                    "AttributePayload": {"gate": {"Ref": "Gate"}},
                },
            },
        },
    })
    _create_template(iot, template, body, prov_role, hook_arn)
    ctx.on_cleanup(_teardown(lambda: iot.delete_provisioning_template(templateName=template),
                             "ResourceNotFoundException"))

    claim = iot.create_provisioning_claim(templateName=template)
    claim_id = claim["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire_cert(iot, claim_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9a-f]{64}", claim_id), (
        f"CreateProvisioningClaim certificateId is not 64 lowercase hex characters (length {len(claim_id)})"
    )
    workdir = tempfile.mkdtemp(prefix="sim2real-ppdeny-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))
    cert_file = os.path.join(workdir, "claim.pem")
    key_file = os.path.join(workdir, "claim.key")
    with open(cert_file, "w") as fh:
        fh.write(claim["certificatePem"])
    with open(key_file, "w") as fh:
        fh.write(claim["keyPair"]["PrivateKey"])

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    provision = f"$aws/provisioning-templates/{template}/provision/json"
    device = _Device(ctx.unique_name("sim2real-ppdeny-dev-"))
    device.connect(*ctx.endpoint_host(host, 8883), cert_file, key_file)
    ctx.on_cleanup(device.close)
    device.listen("$aws/certificates/create/json/accepted", "$aws/certificates/create/json/rejected",
                  f"{provision}/accepted", f"{provision}/rejected")

    def register(serial: str) -> tuple[str, dict, str]:
        topic, created = device.ask("$aws/certificates/create/json", {})
        assert topic == "$aws/certificates/create/json/accepted", f"CreateKeysAndCertificate: {topic!r}"
        cert_id = created["certificateId"]
        ctx.on_cleanup(_teardown(lambda c=cert_id: _retire_cert(iot, c), "ResourceNotFoundException"))
        assert re.fullmatch(r"[0-9a-f]{64}", cert_id), (
            f"the MQTT-issued certificateId is not 64 lowercase hex characters (length {len(cert_id)})"
        )
        cert_arn = iot.describe_certificate(certificateId=cert_id)["certificateDescription"]["certificateArn"]
        thing = f"sim2real-xsvc-gate-{serial}"
        ctx.on_cleanup(_teardown(lambda t=thing, a=cert_arn: _retire_thing(iot, t, a),
                                 "ResourceNotFoundException"))
        topic, answer = device.ask(provision, {
            "certificateOwnershipToken": created["certificateOwnershipToken"],
            "parameters": {"SerialNumber": serial},
        })
        return topic, answer, thing

    topic, answer, allowed_thing = register(ctx.unique_name("ok"))
    assert topic == f"{provision}/accepted", f"the allowed device was answered on {topic!r}: {answer!r}"
    attrs = iot.describe_thing(thingName=allowed_thing)["attributes"]
    assert attrs == {"gate": "passed"}, f"the allowed device's thing has attributes {attrs!r}"

    topic, answer, denied_thing = register(ctx.unique_name("deny"))
    assert topic == f"{provision}/rejected", f"the declined device was answered on {topic!r}: {answer!r}"
    expected = {
        "statusCode": 403,
        "errorCode": "AccessDenied",
        "errorMessage": "Access Denied",
    }
    assert answer == expected, f"RegisterThing refusal was {answer!r}, expected {expected!r}"

    try:
        got = iot.describe_thing(thingName=denied_thing)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"a thing exists for the declined device: {sorted(got)!r}")
    code, msg = got
    assert code == "ResourceNotFoundException", (
        f"DescribeThing for the declined device answered {code!r}, expected 'ResourceNotFoundException'"
    )
    # The account qualifier between the two fixed parts is not graded.
    assert msg.startswith("Thing ") and msg.endswith(f":{denied_thing} not found."), (
        f"DescribeThing not-found message did not name the declined thing: "
        f"{msg.replace(ctx.account, '<account>')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
