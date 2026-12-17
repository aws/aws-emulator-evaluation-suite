"""port-forwarding-session-relays-tcp-bytes-to-a-local-port-and-closes-on-terminate."""

from __future__ import annotations

import hashlib
import json
import re
import ssl
import struct
import time
import uuid
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "port-forwarding-session-relays-tcp-bytes-to-a-local-port-and-closes-on-terminate"
GROUP = "session-port-forwarding"
SERVICES = ["ssm"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_NODE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_NODE_TYPE = "t3.nano"
_PORT = 18742
_DOCUMENT = "AWS-StartPortForwardingSession"
# Data channel frames: header length, 32-byte type, schema version, created time, sequence,
# flags, message id, payload digest, payload type, payload length, payload.
_HEADER_LEN = 116
_PT_OUTPUT, _PT_HANDSHAKE_REQUEST, _PT_HANDSHAKE_RESPONSE, _PT_HANDSHAKE_COMPLETE = 1, 5, 6, 7
# A client version below the multiplexed port protocol, so bytes travel as plain Output frames.
_CLIENT_VERSION = "1.1.61.0"
_SESSION_ID = re.compile(r"^[A-Za-z0-9_.@+=,-]+-[a-z0-9]+$")
_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8,17}$")
_SG_ID = re.compile(r"^sg-[0-9a-f]{8,17}$")
_COMMAND_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s, floor_s=10.0):
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 60.0))


def _node_profile(ctx):
    """An instance profile whose role lets the agent register with Systems Manager."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pfwd-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_NODE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.detach_role_policy(RoleName=n, PolicyArn=_NODE_POLICY),
        "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=_TAG)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_instance_profile(InstanceProfileName=n), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.remove_role_from_instance_profile(InstanceProfileName=n, RoleName=n),
        "NoSuchEntity"))
    return name


def _closed_group(ctx, ec2, vpc_id):
    """A security group of the check's own that admits no inbound traffic at all."""
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-pfwd-sg-"), Description="sim2real no inbound rules",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}])["GroupId"]
    assert _SG_ID.match(group_id), f"security group id shape; got {group_id!r}"

    def delete(gid=group_id):
        # The group stays attached to a terminating instance's interface for a moment.
        for attempt in range(10):
            try:
                ec2.delete_security_group(GroupId=gid)
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 9:
                    raise
            time.sleep(min(2 ** attempt, 20))

    ctx.on_cleanup(_teardown(delete, "InvalidGroup.NotFound"))
    rules = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]["IpPermissions"]
    assert rules == [], f"a new security group has no inbound rules; got {rules!r}"
    return group_id


def _launch_node(ctx, ec2, ssm, profile, group_id, net):
    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"the public image parameter holds an image id; got {image!r}"
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of {net.availability_zones!r} offers {_NODE_TYPE}"
    # A fresh instance profile is refused by RunInstances until IAM has propagated it.
    instance_id = None
    for attempt in range(10):
        try:
            instance_id = ec2.run_instances(
                ImageId=image, InstanceType=_NODE_TYPE, MinCount=1, MaxCount=1,
                SubnetId=net.subnets[zones[0]], SecurityGroupIds=[group_id],
                IamInstanceProfile={"Name": profile},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": "instance", "Tags": _TAG},
                                   {"ResourceType": "volume", "Tags": _TAG}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert _INSTANCE_ID.match(instance_id), f"instance id shape; got {instance_id!r}"

    def terminate(iid=instance_id):
        ec2.terminate_instances(InstanceIds=[iid])
        # Termination outlasts what the check has left; the security group needs it gone.
        deadline = time.monotonic() + _budget_s(ctx, 300.0, floor_s=240.0)
        while True:
            found = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
            states = [i["State"]["Name"] for r in found for i in r["Instances"]]
            if states in ([], ["terminated"]):
                return
            if time.monotonic() > deadline:
                raise AssertionError(f"instance still {states!r} after its terminate")
            time.sleep(2)

    ctx.on_cleanup(_teardown(terminate, "InvalidInstanceID.NotFound"))
    return instance_id


def _wait_online(ctx, ssm, instance_id):
    deadline = time.monotonic() + _budget_s(ctx, 600.0)
    while True:
        info = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
        if info and info[0].get("PingStatus") == "Online":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the instance never reported Online: {info!r}")
        time.sleep(2)


def _serve_locally(ctx, ssm, instance_id, secret):
    """Start a loopback-only TCP server on the node that answers each request line with a digest."""
    server = (
        "import hashlib, socket\n"
        "s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        f"s.bind(('127.0.0.1', {_PORT})); s.listen(4)\n"
        "while True:\n"
        "    c, _ = s.accept(); data = b''\n"
        "    while not data.endswith(b'\\n'):\n"
        "        part = c.recv(4096)\n"
        "        if not part:\n"
        "            break\n"
        "        data += part\n"
        f"    c.sendall(b'served:{secret}:' + hashlib.sha256(data).hexdigest().encode() + b'\\n')\n"
        "    c.close()\n"
    )
    commands = [
        "cat > /opt/pfwd_server.py <<'EOF'\n" + server + "EOF",
        "systemd-run --unit=pfwd-server /usr/bin/python3 /opt/pfwd_server.py",
        f"for i in $(seq 30); do ss -ltn | grep -q '127.0.0.1:{_PORT} ' && exit 0; sleep 1; done",
        "exit 1",
    ]
    command_id = ssm.send_command(
        InstanceIds=[instance_id], DocumentName="AWS-RunShellScript",
        Parameters={"commands": commands}, TimeoutSeconds=120)["Command"]["CommandId"]
    assert _COMMAND_ID.match(command_id), f"command id shape; got {command_id!r}"
    deadline = time.monotonic() + _budget_s(ctx, 240.0)
    while True:
        try:
            inv = ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvocationDoesNotExist":
                raise
            inv = {"Status": "Pending"}
        if inv["Status"] in ("Success", "Failed", "Cancelled", "TimedOut"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the server command never finished: {inv!r}")
        time.sleep(2)
    assert inv["Status"] == "Success", (
        f"the node must be listening on 127.0.0.1:{_PORT}; command ended {inv['Status']!r}, "
        f"stderr {inv.get('StandardErrorContent', '')[-300:]!r}"
    )


def _frame(message_type, sequence, payload_type, payload, flags=0):
    mid = uuid.uuid4().bytes
    return b"".join([
        struct.pack(">I", _HEADER_LEN), message_type.encode().ljust(32, b" "),
        struct.pack(">I", 1), struct.pack(">Q", int(time.time() * 1000)),
        struct.pack(">q", sequence), struct.pack(">Q", flags),
        # The id travels with its two 8-byte halves swapped.
        mid[8:], mid[:8], hashlib.sha256(payload).digest(),
        struct.pack(">I", payload_type), struct.pack(">I", len(payload)), payload,
    ])


def _unframe(raw):
    hlen = struct.unpack(">I", raw[0:4])[0]
    payload_type = struct.unpack(">I", raw[hlen - 4:hlen])[0]
    size = struct.unpack(">I", raw[hlen:hlen + 4])[0]
    return {
        "type": raw[4:36].decode(errors="replace").strip(" \x00"),
        "seq": struct.unpack(">q", raw[48:56])[0],
        "id": str(uuid.UUID(bytes=raw[72:80] + raw[64:72])),
        "payload_type": payload_type,
        "payload": raw[hlen + 4:hlen + 4 + size],
    }


class _Tunnel:
    """The client end of a port session's data channel, written against its framing."""

    def __init__(self, ctx, url, token):
        import websocket

        verify = ctx.http_verify
        if verify is False:
            sslopt = {"cert_reqs": ssl.CERT_NONE}
        elif isinstance(verify, str):
            sslopt = {"ca_certs": verify}
        else:
            sslopt = {}
        self._ws = websocket.create_connection(
            ctx.endpoint_url(url, websocket=True), timeout=3, sslopt=sslopt)
        self._ws.send(json.dumps({
            "MessageSchemaVersion": "1.0", "RequestId": str(uuid.uuid4()),
            "TokenValue": token, "ClientId": str(uuid.uuid4()),
            "ClientVersion": _CLIENT_VERSION}))
        self.next_seq = 0
        self.received = {}
        self.seen = []
        self.handshake = []
        self.closed = None

    def _send(self, payload_type, payload):
        self._ws.send_binary(_frame("input_stream_data", self.next_seq, payload_type, payload))
        self.next_seq += 1

    def write(self, data):
        self._send(_PT_OUTPUT, data)

    def pump(self):
        """Handle one incoming frame; False once the channel has closed."""
        import websocket

        try:
            opcode, data = self._ws.recv_data(control_frame=True)
        except websocket.WebSocketTimeoutException:
            return True
        except (websocket.WebSocketConnectionClosedException, ConnectionError) as exc:
            self.closed = ("socket", type(exc).__name__)
            return False
        if opcode == websocket.ABNF.OPCODE_CLOSE:
            self.closed = ("close", struct.unpack(">H", data[:2])[0] if len(data) >= 2 else None)
            return False
        if opcode != websocket.ABNF.OPCODE_BINARY:
            return True
        msg = _unframe(data)
        self.seen.append((msg["type"], msg["payload_type"]))
        if msg["type"] == "channel_closed":
            self.closed = ("channel_closed", None)
            return False
        if msg["type"] != "output_stream_data":
            return True
        ack = {"AcknowledgedMessageType": msg["type"], "AcknowledgedMessageId": msg["id"],
               "AcknowledgedMessageSequenceNumber": msg["seq"], "IsSequentialMessage": True}
        self._ws.send_binary(_frame("acknowledge", 0, 0, json.dumps(ack).encode(), flags=3))
        if msg["seq"] in self.received or any(s == msg["seq"] for s, _ in self.handshake):
            return True
        if msg["payload_type"] == _PT_HANDSHAKE_REQUEST:
            self.handshake.append((msg["seq"], "request"))
            asked = json.loads(msg["payload"]).get("RequestedClientActions") or []
            self._send(_PT_HANDSHAKE_RESPONSE, json.dumps({
                "ClientVersion": _CLIENT_VERSION,
                "ProcessedClientActions": [
                    {"ActionType": a.get("ActionType"), "ActionStatus": 1} for a in asked],
                "Errors": []}).encode())
        elif msg["payload_type"] == _PT_HANDSHAKE_COMPLETE:
            self.handshake.append((msg["seq"], "complete"))
        elif msg["payload_type"] == _PT_OUTPUT:
            self.received[msg["seq"]] = msg["payload"]
        return True

    def data(self):
        return b"".join(self.received[s] for s in sorted(self.received))

    def pump_until(self, ctx, done, what, cap_s):
        deadline = time.monotonic() + _budget_s(ctx, cap_s)
        while not done(self):
            if time.monotonic() > deadline or not self.pump():
                break
        assert done(self), (
            f"{what} never happened; closed {self.closed!r}, frames {self.seen[-20:]!r}, "
            f"bytes {self.data()[-200:]!r}"
        )

    def close(self):
        try:
            self._ws.close()
        except OSError:
            pass


def _sessions(ssm, state, session_id):
    return ssm.describe_sessions(
        State=state, Filters=[{"key": "SessionId", "value": session_id}])["Sessions"]


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """A port session to a node with no inbound rules relays a TCP request to a loopback port and
    returns the server's answer; TerminateSession closes the channel and the session goes to history.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-sessions-start.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_StartSession.html
    """
    ec2, ssm = ctx.client("ec2"), ctx.client("ssm")
    net = ctx.network()
    profile = _node_profile(ctx)
    group_id = _closed_group(ctx, ec2, net.vpc_id)
    instance_id = _launch_node(ctx, ec2, ssm, profile, group_id, net)
    _wait_online(ctx, ssm, instance_id)
    attached = [g["GroupId"] for r in ec2.describe_instances(InstanceIds=[instance_id])[
        "Reservations"] for i in r["Instances"] for g in i["SecurityGroups"]]
    assert attached == [group_id], f"the node carries only the closed group; got {attached!r}"
    secret = uuid.uuid4().hex
    _serve_locally(ctx, ssm, instance_id, secret)

    params = {"portNumber": [str(_PORT)], "localPortNumber": [str(_PORT)]}
    started = None
    for attempt in range(10):
        try:
            started = ssm.start_session(Target=instance_id, DocumentName=_DOCUMENT,
                                        Parameters=params)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TargetNotConnected" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    session_id = started["SessionId"]
    def end_session(sid=session_id):
        # A session that already ended refuses TerminateSession, so only an active one is ended.
        if _sessions(ssm, "Active", sid):
            ssm.terminate_session(SessionId=sid)

    ctx.on_cleanup(_teardown(end_session, "DoesNotExistException"))
    assert _SESSION_ID.match(session_id) and len(session_id) <= 96, (
        f"session id shape; got {session_id!r}")
    assert started["TokenValue"], "StartSession returns a token for the data channel"
    url = urlsplit(started["StreamUrl"])
    assert (url.scheme, url.path) == ("wss", f"/v1/data-channel/{session_id}"), (
        f"the stream URL is the session's wss data channel; got {(url.scheme, url.path)!r}")

    tunnel = _Tunnel(ctx, started["StreamUrl"], started["TokenValue"])
    ctx.on_cleanup(tunnel.close)
    # The agent relays bytes only once the session-type handshake has completed.
    tunnel.pump_until(ctx, lambda t: (t.handshake or [(0, "")])[-1][1] == "complete",
                      "the session handshake", 120.0)
    request = f"request-{uuid.uuid4().hex}\n".encode()
    tunnel.write(request)
    expected = f"served:{secret}:{hashlib.sha256(request).hexdigest()}\n".encode()
    tunnel.pump_until(ctx, lambda t: expected in t.data(), "the served answer", 120.0)
    assert tunnel.data() == expected, (
        f"the forwarded port returns exactly the served bytes; got {tunnel.data()!r}")
    assert tunnel.closed is None, f"the channel stays open until terminated; got {tunnel.closed!r}"

    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    while not _sessions(ssm, "Active", session_id):
        assert time.monotonic() < deadline, "the open session is listed among active sessions"
        time.sleep(2)

    ended = ssm.terminate_session(SessionId=session_id)
    assert ended["SessionId"] == session_id, f"TerminateSession echoes the id; got {ended!r}"
    tunnel.pump_until(ctx, lambda t: t.closed is not None, "the channel closing", 60.0)

    deadline = time.monotonic() + _budget_s(ctx, 180.0)
    while True:
        history = _sessions(ssm, "History", session_id)
        if history and history[0].get("Status") == "Terminated":
            break
        assert time.monotonic() < deadline, (
            f"the session reaches Terminated in session history; got {history!r}")
        time.sleep(2)
    entry = history[0]
    assert (entry["SessionId"], entry["Target"], entry["DocumentName"]) == (
        session_id, instance_id, _DOCUMENT), f"the history entry names the session; got {entry!r}"
    assert not _sessions(ssm, "Active", session_id), "a terminated session is no longer active"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
