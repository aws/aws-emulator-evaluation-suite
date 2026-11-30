"""native-protocol-stomp-roundtrip-activemq."""
from __future__ import annotations

import secrets
import socket
import ssl
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "native-protocol-stomp-roundtrip-activemq"
GROUP = "native-protocol"
SERVICES = ["mq"]

# ===== helpers =====


def _wait_broker_state(mq, broker_id, target_state, timeout_s=1200.0, interval_s=20.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = mq.describe_broker(BrokerId=broker_id)["BrokerState"]
        if last == target_state:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"broker never reached {target_state}; last observed state={last}")


def _delete_configuration_after_broker(
    mq, broker_id, config_id, timeout_s=600.0, delete_timeout_s=240.0
):
    """Wait until the broker is gone, then delete its configuration (409 while a broker uses it).

    The delete is attempted even when the broker outlasts its wait, with a retry window of its own;
    both waits together stay inside the suite's 900 s teardown budget.
    """
    deadline = time.monotonic() + timeout_s
    lingering = None
    while broker_id:
        try:
            mq.describe_broker(BrokerId=broker_id)
        except mq.exceptions.NotFoundException:
            break
        if time.monotonic() >= deadline:
            lingering = f"broker {broker_id} still present {timeout_s}s after its delete"
            break
        time.sleep(30.0)
    delete_deadline = time.monotonic() + delete_timeout_s
    for attempt in range(6):
        try:
            mq.delete_configuration(ConfigurationId=config_id)
            break
        except mq.exceptions.NotFoundException:
            break
        except mq.exceptions.ConflictException:
            if attempt == 5 or time.monotonic() >= delete_deadline:
                raise AssertionError(lingering or f"configuration {config_id} still in use") from None
        time.sleep(5.0 * 2**attempt)
    if lingering:
        raise AssertionError(lingering)


def _stomp_connect(host: str, port: int, username: str, password: str, timeout_s: float = 30.0):
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port), timeout=timeout_s)
    sock = ssl_ctx.wrap_socket(raw, server_hostname=host)
    sock.settimeout(timeout_s)

    def send_frame(command: str, headers: dict, body: str = "") -> None:
        lines = [command] + [f"{k}:{v}" for k, v in headers.items()]
        frame = "\n".join(lines) + "\n\n" + body + "\x00"
        sock.sendall(frame.encode("utf-8"))

    # Frames are NUL-terminated, but the broker follows the NUL with a keep-alive EOL
    # ("\x00\n"), so the terminator can land mid-buffer, not just at its end. A prior
    # version checked `buf.endswith(b"\x00")`, which never matched that trailing "\n" and
    # read past a perfectly valid CONNECTED response until the socket timed out — a parsing
    # bug that looked identical to the broker never answering. Bytes received after the NUL
    # belong to the NEXT frame and must carry over, or that frame's own read sees a stray
    # leading EOL.
    _leftover = bytearray()

    def read_frame():
        while b"\x00" not in _leftover:
            try:
                chunk = sock.recv(4096)
            except (OSError, ssl.SSLError) as exc:
                raise TimeoutError(
                    f"STOMP read from {host}:{port} failed after {len(_leftover)} byte(s) "
                    f"buffered (partial={bytes(_leftover)[:200]!r}): {exc!r}"
                ) from exc
            if not chunk:
                break
            _leftover.extend(chunk)
        raw, _, rest = bytes(_leftover).partition(b"\x00")
        _leftover.clear()
        _leftover.extend(rest.lstrip(b"\r\n"))
        text = raw.decode("utf-8", errors="replace")
        head, _, body = text.partition("\n\n")
        head_lines = head.split("\n")
        command = head_lines[0] if head_lines else ""
        headers = {}
        for line in head_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k] = v
        return command, headers, body

    send_frame(
        "CONNECT",
        {"accept-version": "1.1", "host": host, "login": username, "passcode": password},
    )
    command, headers, _ = read_frame()
    if command != "CONNECTED":
        sock.close()
        raise AssertionError(f"STOMP CONNECT failed: command={command} headers={headers}")

    return sock, send_frame, read_frame


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A message SENT and SUBSCRIBEd over the broker's real STOMP+SSL wire endpoint round-trips intact.

    This exercises Amazon MQ's actual message-broker data plane (not just the AWS control-plane
    API): a backend that returns 200 to CreateBroker but cannot serve STOMP traffic must fail here.
    """
    ec2 = ctx.client("ec2")
    mq = ctx.client("mq")
    net = ctx.network()

    sg_name = ctx.unique_name("sim2real-mqsg-")
    sg = ec2.create_security_group(
        GroupName=sg_name,
        Description="sim2real mq STOMP roundtrip check",
        VpcId=net.vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": sg_name}]}
        ],
    )
    sg_id = sg["GroupId"]

    def _delete_sg():
        deadline = time.monotonic() + 900.0
        while True:
            try:
                ec2.delete_security_group(GroupId=sg_id)
                return
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or time.monotonic() >= deadline:
                    raise
            time.sleep(2)

    ctx.on_cleanup(_delete_sg)

    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(61614)],
    )

    broker_name = ctx.unique_name("sim2real-mqbroker-")
    username = ctx.unique_name("mquser-")
    password = "S2r-" + secrets.token_urlsafe(18)

    # A broker created without a Configuration gets one that outlives it; this one is the check's.
    configuration = mq.create_configuration(
        EngineType="ACTIVEMQ",
        Name=f"{broker_name}-configuration",
        Tags={"sim2real": CHECK},
    )
    config_id = configuration["Id"]
    broker_id = None
    ctx.on_cleanup(lambda: _delete_configuration_after_broker(mq, broker_id, config_id))

    created = mq.create_broker(
        BrokerName=broker_name,
        Configuration={"Id": config_id, "Revision": configuration["LatestRevision"]["Revision"]},
        DeploymentMode="SINGLE_INSTANCE",
        EngineType="ACTIVEMQ",
        HostInstanceType="mq.t3.micro",
        PubliclyAccessible=False,
        SubnetIds=net.private_subnet_ids[:1],
        SecurityGroups=[sg_id],
        Users=[{"Username": username, "Password": password}],
    )
    broker_id = created["BrokerId"]
    ctx.on_cleanup(lambda: mq.delete_broker(BrokerId=broker_id))

    _wait_broker_state(mq, broker_id, "RUNNING")

    described = mq.describe_broker(BrokerId=broker_id)
    instances = described.get("BrokerInstances", [])
    assert instances, "RUNNING broker has no BrokerInstances/endpoints"
    endpoints = instances[0].get("Endpoints", [])
    stomp_endpoint = next((e for e in endpoints if e.startswith("stomp+ssl://")), None)
    assert stomp_endpoint is not None, endpoints

    rest = stomp_endpoint[len("stomp+ssl://"):]
    host, _, port_str = rest.partition(":")
    host, port = ctx.endpoint_host(host, int(port_str))

    sock, send_frame, read_frame = _stomp_connect(host, port, username, password)
    try:
        queue_name = f"sim2real.{ctx.unique_name('q')}"
        marker = ctx.unique_name("payload-")

        send_frame("SEND", {"destination": f"/queue/{queue_name}", "content-type": "text/plain"}, marker)
        send_frame("SUBSCRIBE", {"id": "sub-0", "destination": f"/queue/{queue_name}", "ack": "auto"})

        received_body = None
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            command, _headers, body = read_frame()
            if command == "MESSAGE" and body == marker:
                received_body = body
                break
        assert received_body == marker, "did not receive the sent payload back over STOMP"

        send_frame("DISCONNECT", {})
    finally:
        sock.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
