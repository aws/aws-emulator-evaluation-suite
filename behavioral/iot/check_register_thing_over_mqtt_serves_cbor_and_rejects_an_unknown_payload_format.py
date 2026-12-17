"""register-thing-over-mqtt-serves-cbor-and-rejects-an-unknown-payload-format."""
from __future__ import annotations

import json
import os
import queue
import shutil
import ssl
import struct
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-thing-over-mqtt-serves-cbor-and-rejects-an-unknown-payload-format"
GROUP = "fleet-provisioning"
SERVICES = ["iot"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _cbor_head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for ai, fmt in ((24, ">B"), (25, ">H"), (26, ">I"), (27, ">Q")):
        if n < 1 << (8 * struct.calcsize(fmt)):
            return bytes([major << 5 | ai]) + struct.pack(fmt, n)
    raise ValueError(f"length {n} too large")


def _cbor_encode(value) -> bytes:
    """Encode maps, arrays, text, bytes, non-negative ints, booleans and null as CBOR."""
    if value is None:
        return b"\xf6"
    if value is True or value is False:
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int) and value >= 0:
        return _cbor_head(0, value)
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, list):
        return _cbor_head(4, len(value)) + b"".join(_cbor_encode(v) for v in value)
    if isinstance(value, dict):
        body = b"".join(_cbor_encode(k) + _cbor_encode(v) for k, v in value.items())
        return _cbor_head(5, len(value)) + body
    raise TypeError(f"cannot encode {type(value).__name__}")


def _cbor_decode(data: bytes):
    """Decode one CBOR item, definite or indefinite length; raise if bytes trail it."""

    def item(i: int):
        first = data[i]
        major, ai = first >> 5, first & 0x1F
        i += 1
        if major == 7:
            simple = {20: False, 21: True, 22: None}
            if ai in simple:
                return simple[ai], i
            if ai == 25:
                return struct.unpack(">e", data[i:i + 2])[0], i + 2
            if ai == 26:
                return struct.unpack(">f", data[i:i + 4])[0], i + 4
            if ai == 27:
                return struct.unpack(">d", data[i:i + 8])[0], i + 8
            raise ValueError(f"unsupported simple value {ai}")
        if ai == 31 and major in (2, 3, 4, 5):
            return indefinite(major, i)
        if ai < 24:
            n = ai
        elif ai in (24, 25, 26, 27):
            size = 1 << (ai - 24)
            n = int.from_bytes(data[i:i + size], "big")
            i += size
        else:
            raise ValueError(f"reserved length {ai} at offset {i - 1}")
        if major == 0:
            return n, i
        if major == 1:
            return -1 - n, i
        if major == 2:
            return data[i:i + n], i + n
        if major == 3:
            return data[i:i + n].decode(), i + n
        if major == 4:
            out = []
            for _ in range(n):
                v, i = item(i)
                out.append(v)
            return out, i
        if major == 5:
            out = {}
            for _ in range(n):
                k, i = item(i)
                out[k], i = item(i)
            return out, i
        if major == 6:
            return item(i)
        raise ValueError(f"unsupported major type {major}")

    def indefinite(major: int, i: int):
        """Items up to the 0xff break: string chunks joined, array items, map pairs."""
        parts: list = []
        while data[i] != 0xFF:
            v, i = item(i)
            parts.append(v)
        i += 1
        if major == 2:
            return b"".join(parts), i
        if major == 3:
            return "".join(parts), i
        if major == 4:
            return parts, i
        return dict(zip(parts[0::2], parts[1::2])), i

    value, end = item(0)
    if end != len(data):
        raise ValueError(f"{len(data) - end} byte(s) trail the CBOR item")
    return value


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


def _retry(fn, code: str, attempts: int = 8) -> None:
    """Run ``fn`` again with backoff while it answers ``code`` (a detach or role still settling)."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _delete_certificate(iot, cert_id: str) -> None:
    try:
        iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _retry(lambda: iot.delete_certificate(certificateId=cert_id, forceDelete=True),
           "DeleteConflictException")


def _delete_thing(iot, thing: str) -> None:
    try:
        principals = iot.list_thing_principals(thingName=thing)["principals"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for p in principals:
        iot.detach_thing_principal(thingName=thing, principal=p)
    _retry(lambda: iot.delete_thing(thingName=thing), "InvalidRequestException")


def _thing_exists(iot, thing: str) -> bool:
    """Whether DescribeThing finds ``thing``."""
    try:
        iot.describe_thing(thingName=thing)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _things_of(iot, cert_arn: str, want: list) -> list:
    """Things attached to the certificate, polled for up to 60 s until they equal ``want``."""
    deadline = time.monotonic() + 60
    while True:
        linked = iot.list_principal_things(principal=cert_arn)["things"]
        if linked == want or time.monotonic() > deadline:
            return linked
        time.sleep(1)


class _Broker:
    """One MQTT over TLS session with X.509 client authentication, queueing what arrives."""

    def __init__(self, ctx, host: str, cert_path: str, key_path: str, client_id: str):
        import paho.mqtt.client as mqtt

        self.inbox: queue.Queue = queue.Queue()
        self.events: queue.Queue = queue.Queue()
        self.client = mqtt.Client(
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2, client_id=client_id,
            protocol=mqtt.MQTTv311,
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        tls.load_cert_chain(cert_path, key_path)
        self.client.tls_set_context(tls)
        self.client.on_connect = lambda c, u, f, rc, p=None: self.events.put(("connect", str(rc)))
        self.client.on_disconnect = (
            lambda c, u, f, rc, p=None: self.events.put(("disconnect", str(rc))))
        self.client.on_subscribe = lambda c, u, mid, rcs, p=None: self.events.put(("suback", mid))
        self.client.on_message = lambda c, u, m: self.inbox.put((m.topic, bytes(m.payload)))
        self.host, self.port = ctx.endpoint_host(host, 8883)

    def connect(self) -> tuple:
        """Open the session; return the first connection event as (kind, reason)."""
        self.client.connect(self.host, self.port, keepalive=60)
        self.client.loop_start()
        return self._event(30)

    def _event(self, timeout: float):
        try:
            return self.events.get(timeout=timeout)
        except queue.Empty:
            raise AssertionError(f"no MQTT acknowledgement within {timeout}s") from None

    def subscribe(self, topics: list) -> None:
        self.client.subscribe([(t, 1) for t in topics])
        kind, _ = self._event(30)
        assert kind == "suback", f"subscribe answered {kind!r}"

    def request(self, topic: str, payload: bytes, budget_s: float = 30.0):
        """Publish and return (topic, payload) of the first reply."""
        self.client.publish(topic, payload, qos=1)
        try:
            got = self.inbox.get(timeout=budget_s)
        except queue.Empty:
            raise AssertionError(f"no reply to {topic!r} within {budget_s}s") from None
        return got

    def close(self) -> None:
        self.client.disconnect()
        self.client.loop_stop()


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:native",
      "plane:data")
def run(ctx) -> None:
    """Fleet provisioning over MQTT answers a CBOR RegisterThing in CBOR and registers the thing;
    a request on a payload-format segment other than json or cbor draws an empty rejection and
    registers nothing, and the same request then succeeds on the cbor topic.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/fleet-provision-api.html
    """
    import paho.mqtt.client  # noqa: F401

    iot, iam = ctx.client("iot"), ctx.client("iam")
    template = ctx.unique_name("sim2real-fp-tpl-")
    role = ctx.unique_name("sim2real-fp-role-")
    policy = ctx.unique_name("sim2real-fp-claim-")
    thing_prefix = ctx.unique_name("sim2real-fp-dev-") + "-"
    client_id = ctx.unique_name("sim2real-fp-client-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": "fleet-provisioning"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="register", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["iot:CreateThing", "iot:DescribeThing", "iot:UpdateThing",
                       "iot:DescribeCertificate", "iot:UpdateCertificate",
                       "iot:AttachThingPrincipal", "iot:ListThingPrincipals",
                       "iot:ListPrincipalThings", "iot:ListAttachedPolicies",
                       "iot:ListPrincipalPolicies", "iot:ListThingGroupsForThing",
                       "iot:DescribeThingGroup", "iot:DescribeThingType", "iot:RegisterThing"],
            "Resource": "*",
        }],
    }))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="register"), "NoSuchEntity"))

    # fixed-wait: IAM propagation of the new provisioning role exposes no condition to poll
    time.sleep(10)

    body = {
        "Parameters": {"SerialNumber": {"Type": "String"},
                       "AWS::IoT::Certificate::Id": {"Type": "String"}},
        "Resources": {
            "thing": {"Type": "AWS::IoT::Thing", "Properties": {
                "ThingName": {"Fn::Join": ["", [thing_prefix, {"Ref": "SerialNumber"}]]}}},
            "certificate": {"Type": "AWS::IoT::Certificate", "Properties": {
                "CertificateId": {"Ref": "AWS::IoT::Certificate::Id"}, "Status": "ACTIVE"}},
        },
    }
    ctx.on_cleanup(_teardown(
        lambda t=template: iot.delete_provisioning_template(templateName=t),
        "ResourceNotFoundException"))
    _retry(lambda: iot.create_provisioning_template(
        templateName=template, templateBody=json.dumps(body), enabled=True,
        provisioningRoleArn=role_arn, tags=[{"Key": "sim2real", "Value": "fleet-provisioning"}],
    ), "InvalidRequestException")

    base = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    prov = f"$aws/provisioning-templates/{template}/provision"
    iot.create_policy(policyName=policy, policyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{base}:client/{client_id}"},
            {"Effect": "Allow", "Action": ["iot:Publish", "iot:Receive"], "Resource": [
                f"{base}:topic/$aws/certificates/create/*", f"{base}:topic/{prov}/*"]},
            {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": [
                f"{base}:topicfilter/$aws/certificates/create/*", f"{base}:topicfilter/{prov}/*"]},
        ],
    }), tags=[{"Key": "sim2real", "Value": "fleet-provisioning"}])
    ctx.on_cleanup(_teardown(
        lambda p=policy: iot.delete_policy(policyName=p), "ResourceNotFoundException"))

    claim = iot.create_keys_and_certificate(setAsActive=True)
    ctx.on_cleanup(lambda c=claim["certificateId"]: _delete_certificate(iot, c))
    iot.attach_policy(policyName=policy, target=claim["certificateArn"])
    ctx.on_cleanup(_teardown(
        lambda p=policy, a=claim["certificateArn"]: iot.detach_policy(policyName=p, target=a),
        "ResourceNotFoundException"))

    workdir = tempfile.mkdtemp(prefix="sim2real-fp-")
    ctx.on_cleanup(lambda d=workdir: shutil.rmtree(d, ignore_errors=True))
    cert_path, key_path = os.path.join(workdir, "c.pem"), os.path.join(workdir, "k.pem")
    with open(cert_path, "w") as f:
        f.write(claim["certificatePem"])
    with open(key_path, "w") as f:
        f.write(claim["keyPair"]["PrivateKey"])

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    broker = _Broker(ctx, host, cert_path, key_path, client_id)
    ctx.on_cleanup(broker.close)
    # a newly attached policy can take a few seconds to authorize the connection
    delay = 1.0
    for attempt in range(8):
        answer = broker.connect()
        if answer == ("connect", "Success") or attempt == 7:
            break
        broker.client.loop_stop()
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    assert answer == ("connect", "Success"), f"MQTT connect answered {answer!r}"
    broker.subscribe([
        "$aws/certificates/create/cbor/accepted", "$aws/certificates/create/cbor/rejected",
        f"{prov}/cbor/accepted", f"{prov}/cbor/rejected",
        f"{prov}/xml/accepted", f"{prov}/xml/rejected",
    ])

    def new_certificate() -> dict:
        topic, raw = broker.request("$aws/certificates/create/cbor", _cbor_encode({}))
        assert topic == "$aws/certificates/create/cbor/accepted", (
            f"CreateKeysAndCertificate over MQTT answered on {topic!r}: {raw[:200]!r}")
        reply = _cbor_decode(raw)
        ctx.on_cleanup(lambda c=reply["certificateId"]: _delete_certificate(iot, c))
        return reply

    first = new_certificate()
    serial = ctx.unique_name("sn")
    thing = thing_prefix + serial
    ctx.on_cleanup(lambda t=thing: _delete_thing(iot, t))
    request = {"certificateOwnershipToken": first["certificateOwnershipToken"],
               "parameters": {"SerialNumber": serial}}
    delay = 2.0
    for attempt in range(6):
        topic, raw = broker.request(f"{prov}/cbor", _cbor_encode(request))
        if topic == f"{prov}/cbor/accepted" or attempt == 5:
            break
        # the new provisioning role's permissions may not be in effect yet: no API reports it
        if _cbor_decode(raw).get("errorCode") != "AccessDenied":
            break
        time.sleep(delay)
        delay = min(delay * 2, 10.0)
    assert topic == f"{prov}/cbor/accepted", f"RegisterThing answered on {topic!r}: {raw[:300]!r}"
    reply = _cbor_decode(raw)
    assert reply.get("thingName") == thing, f"RegisterThing in CBOR replied {reply!r}"
    described = iot.describe_thing(thingName=thing)["thingName"]
    assert described == thing, f"DescribeThing of the registered thing returned {described!r}"
    status = iot.describe_certificate(certificateId=first["certificateId"])
    assert status["certificateDescription"]["status"] == "ACTIVE", (
        f"the registered certificate is {status['certificateDescription']['status']!r}")
    linked = _things_of(iot, status["certificateDescription"]["certificateArn"], [thing])
    assert linked == [thing], f"the registered certificate is attached to {linked!r}"

    second = new_certificate()
    serial2 = ctx.unique_name("sn")
    thing2 = thing_prefix + serial2
    ctx.on_cleanup(lambda t=thing2: _delete_thing(iot, t))
    request2 = _cbor_encode({"certificateOwnershipToken": second["certificateOwnershipToken"],
                             "parameters": {"SerialNumber": serial2}})
    topic, raw = broker.request(f"{prov}/xml", request2)
    assert (topic, raw) == (f"{prov}/xml/rejected", b""), (
        f"a request on the xml payload format answered on {topic!r} with {raw[:200]!r}")
    held = iot.describe_certificate(certificateId=second["certificateId"])["certificateDescription"]
    assert held["status"] == "PENDING_ACTIVATION", (
        f"the certificate offered on the xml format is {held['status']!r}")
    linked = iot.list_principal_things(principal=held["certificateArn"])["things"]
    assert linked == [], f"the certificate offered on the xml format is attached to {linked!r}"
    assert not _thing_exists(iot, thing2), "the request on the xml format created its thing"

    topic, raw = broker.request(f"{prov}/cbor", request2)
    assert topic == f"{prov}/cbor/accepted", (
        f"the same request on the cbor format answered on {topic!r}: {raw[:300]!r}")
    second_reply = _cbor_decode(raw)
    assert second_reply.get("thingName") == thing2, f"RegisterThing in CBOR replied {second_reply!r}"
    linked = _things_of(iot, held["certificateArn"], [thing2])
    assert linked == [thing2], f"after the cbor request the certificate is attached to {linked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
