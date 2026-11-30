"""pre-provisioning-hook-denial-rejected."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import queue
import shutil
import socket
import ssl
import tempfile
import time
import zipfile

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "pre-provisioning-hook-denial-rejected"
GROUP = "fleet-provisioning-hook"
SERVICES = ["iam", "iot", "lambda"]

_REGISTRATION_POLICY = "AWSIoTThingsRegistration"

# The hook admits only devices that declare the approved site.
_HOOK_SOURCE = """
def hook(event, context):
    params = event.get("parameters") or {}
    return {"allowProvisioning": params.get("Site") == "approved"}
"""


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
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 30.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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


def _role(ctx, iam, service: str, policy_arn: str | None) -> str:
    name = ctx.unique_name("sim2real-xsvc-pph-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy_arn:
        iam.put_role_policy(RoleName=name, PolicyName=policy_arn,
                            PolicyDocument=_inline_document(ctx, policy_arn))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy_arn), "NoSuchEntity"))
    return arn


def _hook_package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hook.py", _HOOK_SOURCE)
    return buf.getvalue()


def _retry_role(fn, code: str):
    """Call ``fn``, waiting out a just-created role that the service cannot use yet."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _delete_certificate(iot, cert_id: str) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _delete_device(iot, thing: str, cert_arn: str, cert_id: str) -> None:
    """Detach the provisioned certificate, then delete the thing and the certificate."""
    try:
        iot.detach_thing_principal(thingName=thing, principal=cert_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for attempt in range(8):
        try:
            iot.delete_thing(thingName=thing)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                break
            # The principal detach settles before the thing can go.
            if code != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    _teardown(lambda: _delete_certificate(iot, cert_id), "ResourceNotFoundException")()


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call succeeded: {result!r}")


class _Mqtt:
    """A paho client that queues every message it receives on the topics it subscribes to."""

    def __init__(self, client_id: str, host: str, port: int, cert: str, key: str):
        import paho.mqtt.client as mqtt

        self._mqtt = mqtt
        self.inbox: queue.Queue = queue.Queue()
        self._acks: queue.Queue = queue.Queue()
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
        self.client.tls_set(cert_reqs=ssl.CERT_NONE, certfile=cert, keyfile=key)
        self.client.on_connect = lambda c, u, f, rc, p: self._acks.put(("connect", rc))
        self.client.on_subscribe = lambda c, u, mid, rcs, p: self._acks.put(("sub", mid))
        self.client.on_message = lambda c, u, msg: self.inbox.put((msg.topic, msg.payload))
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
        kind, rc = self._acks.get(timeout=30)
        assert (kind, str(rc)) == ("connect", "Success"), f"MQTT connect answered {kind} {rc}"

    def request(self, topic: str, payload: dict, timeout_s: float = 30.0) -> tuple[str, dict]:
        """Publish to ``topic`` and return the first answer on its accepted or rejected topic."""
        result, mid = self.client.subscribe([(f"{topic}/accepted", 1), (f"{topic}/rejected", 1)])
        assert result == self._mqtt.MQTT_ERR_SUCCESS, f"subscribe to {topic} returned {result}"
        assert self._acks.get(timeout=20) == ("sub", mid), f"no SUBACK for {topic}"
        self.client.publish(topic, json.dumps(payload), qos=1)
        got_topic, body = self.inbox.get(timeout=timeout_s)
        return got_topic, json.loads(body)

    def close(self) -> None:
        self.client.disconnect()
        self.client.loop_stop()


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native", "plane:data")
def run(ctx) -> None:
    """A pre-provisioning hook that does not allow the request makes RegisterThing refuse it and
    register no thing, while a device the same hook allows is registered.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/pre-provisioning-hook.html
    """
    missing = [m for m in ("paho",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    import paho.mqtt.client  # noqa: F401

    iam = ctx.client("iam")
    iot = ctx.client("iot")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    provisioning_role = _role(ctx, iam, "iot.amazonaws.com", _REGISTRATION_POLICY)
    hook_role = _role(ctx, iam, "lambda.amazonaws.com", None)

    fn = ctx.unique_name("sim2real-xsvc-pphfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _retry_role(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Role=hook_role, Handler="hook.hook",
        Code={"ZipFile": _hook_package()}, Timeout=4, Tags={"sim2real": CHECK},
    ), "InvalidParameterValueException")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    template = ctx.unique_name("sim2real-xsvc-pphtmpl-")
    template_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:provisioningtemplate/{template}"
    lam.add_permission(FunctionName=fn, StatementId="iot-pre-provisioning",
                       Action="lambda:InvokeFunction", Principal="iot.amazonaws.com",
                       SourceArn=template_arn, SourceAccount=ctx.account)

    body = {
        "Parameters": {
            "SerialNumber": {"Type": "String"}, "Site": {"Type": "String"},
            "AWS::IoT::Certificate::Id": {"Type": "String"},
        },
        "Resources": {
            "thing": {"Type": "AWS::IoT::Thing", "Properties": {
                "ThingName": {"Ref": "SerialNumber"},
                "AttributePayload": {"site": {"Ref": "Site"}}}},
            "certificate": {"Type": "AWS::IoT::Certificate", "Properties": {
                "CertificateId": {"Ref": "AWS::IoT::Certificate::Id"}, "Status": "Active"}},
        },
    }
    _retry_role(lambda: iot.create_provisioning_template(
        templateName=template, templateBody=json.dumps(body), enabled=True,
        provisioningRoleArn=provisioning_role,
        preProvisioningHook={"targetArn": fn_arn, "payloadVersion": "2020-04-01"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    ), "InvalidRequestException")
    ctx.on_cleanup(_teardown(lambda: iot.delete_provisioning_template(templateName=template),
                             "ResourceNotFoundException"))

    claim = iot.create_keys_and_certificate(setAsActive=True)
    claim_id = claim["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _delete_certificate(iot, claim_id),
                             "ResourceNotFoundException"))
    policy = ctx.unique_name("sim2real-xsvc-pphclaim-")
    topic_root = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    iot.create_policy(policyName=policy, tags=[{"Key": "sim2real", "Value": CHECK}],
                      policyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                          {"Effect": "Allow", "Action": "iot:Connect", "Resource": "*"},
                          {"Effect": "Allow", "Action": ["iot:Publish", "iot:Receive"], "Resource": [
                              f"{topic_root}:topic/$aws/certificates/create/*",
                              f"{topic_root}:topic/$aws/provisioning-templates/{template}/provision/*"]},
                          {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": [
                              f"{topic_root}:topicfilter/$aws/certificates/create/*",
                              f"{topic_root}:topicfilter/$aws/provisioning-templates/{template}/provision/*"]},
                      ]}))
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy),
                             "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=claim["certificateArn"])
    ctx.on_cleanup(_teardown(lambda: iot.detach_policy(policyName=policy,
                                                       target=claim["certificateArn"]),
                             "ResourceNotFoundException"))

    workdir = tempfile.mkdtemp(prefix="sim2real-pph-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir))
    cert_path, key_path = os.path.join(workdir, "claim.pem"), os.path.join(workdir, "claim.key")
    with open(cert_path, "w") as fh:
        fh.write(claim["certificatePem"])
    with open(key_path, "w") as fh:
        fh.write(claim["keyPair"]["PrivateKey"])

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    device = _Mqtt(ctx.unique_name("sim2real-pph-"), *ctx.endpoint_host(host, 8883),
                   cert_path, key_path)
    ctx.on_cleanup(device.close)
    provision_topic = f"$aws/provisioning-templates/{template}/provision/json"

    def register(serial: str, site: str) -> tuple[str, dict]:
        topic, minted = device.request("$aws/certificates/create/json", {})
        assert topic.endswith("/accepted"), f"CreateKeysAndCertificate over MQTT answered {minted!r}"
        cert_id = minted["certificateId"]
        cert_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:cert/{cert_id}"
        ctx.on_cleanup(lambda: _delete_device(iot, serial, cert_arn, cert_id))
        return device.request(provision_topic, {
            "certificateOwnershipToken": minted["certificateOwnershipToken"],
            "parameters": {"SerialNumber": serial, "Site": site}})

    denied_serial = ctx.unique_name("sim2real-xsvc-pphdeny-")
    topic, refused = register(denied_serial, "quarantine")
    assert (topic.rsplit("/", 1)[-1], refused) == ("rejected", {
        "statusCode": 403, "errorCode": "AccessDenied", "errorMessage": "Access Denied"}), (
        f"a request the hook did not allow answered on {topic.rsplit('/', 1)[-1]}: {refused!r}")

    approved_serial = ctx.unique_name("sim2real-xsvc-pphok-")
    topic, accepted = register(approved_serial, "approved")
    assert topic.endswith("/accepted"), f"a request the hook allowed answered {accepted!r}"
    assert accepted["thingName"] == approved_serial, (
        "the allowed request registered a thing not named by its serial")
    attrs = iot.describe_thing(thingName=approved_serial)["attributes"]
    assert attrs == {"site": "approved"}, f"the allowed thing carries attributes {attrs!r}"

    missing = _refusal(lambda: iot.describe_thing(thingName=denied_serial))
    assert missing == ("ResourceNotFoundException", f"Thing {ctx.account}:{denied_serial} not found."), (
        f"reading the refused device's thing answered {missing!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
