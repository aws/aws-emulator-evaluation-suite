"""session-log-in-s3-is-encrypted-under-the-bucket-default-key."""
from __future__ import annotations

import hashlib
import json
import ssl
import struct
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-log-in-s3-is-encrypted-under-the-bucket-default-key"
GROUP = "session-logging"
SERVICES = ["kms", "ssm"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.nano"
_PREFIX = "session-logs"
# Agent message framing: header length, then the payload type and length that close the header.
_HEADER = 116
_STDIO, _HANDSHAKE_REQUEST, _HANDSHAKE_RESPONSE = 1, 5, 6


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _teardown(undo, *gone):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap_s):
    """A wait bound under the time the check has left, never below a short floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 60.0))


def _frame(kind, seq, payload_type, payload, flags=0):
    mid = uuid.uuid4().bytes
    head = struct.pack(">I", _HEADER) + kind.encode().ljust(32, b" ")
    head += struct.pack(">IQqQ", 1, int(time.time() * 1000), seq, flags)
    # The agent orders the message id's two 8-byte halves low half first.
    head += mid[8:] + mid[:8] + hashlib.sha256(payload).digest()
    return head + struct.pack(">II", payload_type, len(payload)) + payload


def _unframe(data):
    size = struct.unpack(">I", data[:4])[0]
    ptype, plen = struct.unpack(">II", data[size - 4:size + 4])
    raw_id = data[64:80]
    return {
        "kind": data[4:36].decode(errors="replace").strip(" \x00"),
        "seq": struct.unpack(">q", data[48:56])[0],
        "id": str(uuid.UUID(bytes=raw_id[8:] + raw_id[:8])),
        "ptype": ptype,
        "body": data[size + 4:size + 4 + plen],
    }


class _Shell:
    """One session's data channel: opens it, answers the handshake, acks output, sends keystrokes."""

    def __init__(self, ctx, url, token):
        import websocket

        self._ws_mod = websocket
        verify = ctx.http_verify
        if verify is False:
            sslopt = {"cert_reqs": ssl.CERT_NONE}
        elif isinstance(verify, str):
            sslopt = {"ca_certs": verify}
        else:
            sslopt = {}
        self.ws = websocket.create_connection(
            ctx.endpoint_url(url, websocket=True), timeout=5, sslopt=sslopt
        )
        self.ws.send(json.dumps({
            "MessageSchemaVersion": "1.0", "RequestId": str(uuid.uuid4()),
            "TokenValue": token, "ClientId": str(uuid.uuid4()), "ClientVersion": "1.2.0.0",
        }))
        self.next_seq = 0
        self.stdout = {}
        self.kinds = []
        self.closed = False

    def _send(self, payload_type, payload):
        self.ws.send_binary(_frame("input_stream_data", self.next_seq, payload_type, payload))
        self.next_seq += 1

    def type_line(self, line):
        self._send(_STDIO, line.encode())

    def pump(self):
        """Handle one frame; records a closed channel instead of raising."""
        ws = self._ws_mod
        try:
            opcode, data = self.ws.recv_data(control_frame=True)
        except ws.WebSocketTimeoutException:
            return
        except ws.WebSocketConnectionClosedException:
            self.closed = True
            return
        if opcode == ws.ABNF.OPCODE_CLOSE:
            self.closed = True
            return
        if opcode != ws.ABNF.OPCODE_BINARY:
            return
        msg = _unframe(data)
        self.kinds.append(msg["kind"])
        if msg["kind"] == "channel_closed":
            self.closed = True
            return
        if msg["kind"] != "output_stream_data":
            return
        ack = json.dumps({
            "AcknowledgedMessageType": msg["kind"], "AcknowledgedMessageId": msg["id"],
            "AcknowledgedMessageSequenceNumber": msg["seq"], "IsSequentialMessage": True,
        }).encode()
        self.ws.send_binary(_frame("acknowledge", 0, 0, ack, flags=3))
        if msg["ptype"] == _HANDSHAKE_REQUEST:
            asked = json.loads(msg["body"]).get("RequestedClientActions", [])
            answer = {
                "ClientVersion": "1.2.0.0",
                "ProcessedClientActions": [
                    {"ActionType": a["ActionType"], "ActionStatus": 1} for a in asked
                ],
                "Errors": [],
            }
            self._send(_HANDSHAKE_RESPONSE, json.dumps(answer).encode())
        elif msg["ptype"] == _STDIO:
            self.stdout.setdefault(msg["seq"], msg["body"])

    def text(self):
        return b"".join(self.stdout[k] for k in sorted(self.stdout)).decode(errors="replace")

    def wait_for(self, ctx, cond, what, cap_s):
        deadline = time.monotonic() + _wait_budget(ctx, cap_s)
        while not cond() and not self.closed and time.monotonic() < deadline:
            self.pump()
        assert cond(), (
            f"{what} did not happen; frames {self.kinds[-12:]!r}, output tail {self.text()[-300:]!r}"
        )

    def close(self):
        try:
            self.ws.close()
        except OSError:
            pass


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _log_bucket(ctx, s3, key_arn):
    """A private bucket whose default encryption is SSE-KMS under the check's own key."""
    bucket = ctx.unique_name("sim2real-xsvc-sesslog-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, _teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
    })
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn},
        "BucketKeyEnabled": False,
    }]})
    return bucket


def _instance_profile(ctx, iam, bucket, key_arn):
    """A role for the instance: the Systems Manager core policy plus writing logs to the bucket."""
    name = ctx.unique_name("sim2real-xsvc-sesslog-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG])
    _on_cleanup(ctx, _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE)
    _on_cleanup(ctx, _teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CORE), "NoSuchEntity"))
    logging = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:GetEncryptionConfiguration", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": key_arn},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="session-log-writes",
                        PolicyDocument=json.dumps(logging))
    _on_cleanup(ctx, _teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="session-log-writes"),
        "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[_TAG])
    _on_cleanup(ctx, _teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    _on_cleanup(ctx, _teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name), "NoSuchEntity"))
    return name


def _online_instance(ctx, ec2, ssm, profile):
    """Launch a small instance under ``profile`` and wait until Systems Manager reports it Online."""
    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone among {net.availability_zones!r} offers {_TYPE}"

    # RunInstances refuses an instance profile IAM has not propagated yet.
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    attempt = 0
    while True:
        attempt += 1
        try:
            iid = ec2.run_instances(
                ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
                SubnetId=net.subnets[zones[0]], IamInstanceProfile={"Name": profile},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": "instance", "Tags": [_TAG]},
                                   {"ResourceType": "volume", "Tags": [_TAG]}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt >= 10
                    or time.monotonic() > deadline):
                raise
            time.sleep(min(2 ** attempt, 15))

    def terminate(instance_id=iid):
        ec2.terminate_instances(InstanceIds=[instance_id])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    _on_cleanup(ctx, _teardown(terminate, "InvalidInstanceID.NotFound"))

    deadline = time.monotonic() + _wait_budget(ctx, 600.0)
    seen = []
    while time.monotonic() < deadline:
        seen = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [iid]}])["InstanceInformationList"]
        if seen and seen[0].get("PingStatus") == "Online":
            return iid
        time.sleep(2)
    raise AssertionError(f"the instance never reported Online to Systems Manager: {seen!r}")


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """A session whose document logs to S3 with encryption enabled writes its transcript into the
    bucket under the bucket's default KMS key, so the log object carries that key and the output.
    """
    _FAILED_TEARDOWNS.clear()
    kms, s3, iam = ctx.client("kms"), ctx.client("s3"), ctx.client("iam")
    ec2, ssm = ctx.client("ec2"), ctx.client("ssm")

    key = kms.create_key(Description="sim2real session log bucket key",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    _on_cleanup(ctx, _teardown(
        lambda kid=key["KeyId"]: _schedule_key_deletion(kms, KeyId=kid, PendingWindowInDays=7),
        "NotFoundException"))
    bucket = _log_bucket(ctx, s3, key["Arn"])
    profile = _instance_profile(ctx, iam, bucket, key["Arn"])
    instance_id = _online_instance(ctx, ec2, ssm, profile)

    document = ctx.unique_name("sim2real-xsvc-sesslog-doc-")
    content = {
        "schemaVersion": "1.0", "description": "Shell session logged to S3",
        "sessionType": "Standard_Stream",
        "inputs": {"s3BucketName": bucket, "s3KeyPrefix": _PREFIX, "s3EncryptionEnabled": True,
                   "runAsEnabled": False, "idleSessionTimeout": "20",
                   "shellProfile": {"linux": "", "windows": ""}},
    }
    ssm.create_document(Name=document, DocumentType="Session", DocumentFormat="JSON",
                        Content=json.dumps(content), Tags=[_TAG])
    _on_cleanup(ctx, _teardown(lambda: ssm.delete_document(Name=document), "InvalidDocument"))

    # An instance just reported Online can still be opening its messaging channel.
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while True:
        try:
            started = ssm.start_session(Target=instance_id, DocumentName=document)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TargetNotConnected" or (
                    time.monotonic() > deadline):
                raise
            time.sleep(2)
    session_id = started["SessionId"]
    _on_cleanup(ctx, _teardown(lambda sid=session_id: ssm.terminate_session(SessionId=sid),
                             "ValidationException", "DoesNotExistException"))

    shell = _Shell(ctx, started["StreamUrl"], started["TokenValue"])
    _on_cleanup(ctx, shell.close)
    left, right = "kmslog", uuid.uuid4().hex[:12]
    joined = f"{left}-{right}"
    # The shell prints the joined marker; the typed command never contains it verbatim.
    shell.wait_for(ctx, lambda: "$" in shell.text() or "#" in shell.text(), "a shell prompt", 120.0)
    shell.type_line(f"printf '%s-%s\\n' {left} {right}\n")
    shell.wait_for(ctx, lambda: joined in shell.text(), "the marker in the shell output", 60.0)
    shell.type_line("exit\n")
    shell.wait_for(ctx, lambda: shell.closed, "the channel closing after exit", 60.0)

    expected_key = f"{_PREFIX}/{session_id}.log"
    deadline = time.monotonic() + _wait_budget(ctx, 180.0)
    found = []
    while True:
        found = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix=f"{_PREFIX}/") for o in page.get("Contents", [])]
        if expected_key in found:
            break
        assert time.monotonic() < deadline, (
            f"no session log reached the bucket; objects under the prefix: {found!r}"
        )
        time.sleep(2)

    head = s3.head_object(Bucket=bucket, Key=expected_key)
    assert (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId")) == ("aws:kms", key["Arn"]), (
        f"the session log must be encrypted under the bucket's default key, got "
        f"{(head.get('ServerSideEncryption'), head.get('SSEKMSKeyId'))!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=expected_key)["Body"].read().decode(errors="replace")
    assert joined in body, f"the session log must hold the shell output; its tail is {body[-300:]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
