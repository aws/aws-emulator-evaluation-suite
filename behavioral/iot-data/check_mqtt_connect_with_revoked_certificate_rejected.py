"""mqtt-connect-with-revoked-certificate-rejected."""
from __future__ import annotations

import json
import os
import shutil
import ssl
import tempfile
import threading
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "mqtt-connect-with-revoked-certificate-rejected"
GROUP = "auth"
SERVICES = ["iot-data"]

# paho's code for a socket the broker closed before any CONNACK arrived.
_CONNECTION_LOST = 7


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """Code and message ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _remove_certificate(iot, cert_id: str, cert_arn: str, policy: str) -> None:
    """Detach the policy, deactivate an active certificate, then delete it (a revoked one deletes as it is)."""
    _teardown(lambda: iot.detach_policy(policyName=policy, target=cert_arn), "ResourceNotFoundException")()
    try:
        status = iot.describe_certificate(certificateId=cert_id)["certificateDescription"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status == "ACTIVE":
        iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    _teardown(
        lambda: iot.delete_certificate(certificateId=cert_id, forceDelete=True), "ResourceNotFoundException"
    )()


def _session(ctx, host: str, client_id: str, cert_path: str, key_path: str, *, wait_s: float = 30.0) -> dict:
    """One MQTT 3.1.1 connect over mutual TLS; returns the CONNACK code and the drop code seen."""
    import paho.mqtt.client as mqtt

    seen: dict = {"connack": None, "dropped": None}
    event = threading.Event()

    def on_connect(_client, _userdata, _flags, rc, *_rest):
        seen["connack"] = int(rc)
        event.set()

    def on_disconnect(_client, _userdata, rc, *_rest):
        seen["dropped"] = int(rc)
        event.set()

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1, client_id=client_id)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.load_cert_chain(cert_path, key_path)
    client.tls_set_context(tls)
    client.on_connect = on_connect
    client.on_disconnect = on_disconnect
    client.connect(*ctx.endpoint_host(host, 8883), keepalive=60)
    client.loop_start()
    ctx.on_cleanup(lambda: _close(client))
    assert event.wait(wait_s), f"the broker neither answered CONNECT nor closed the socket in {wait_s}s"
    seen["client"] = client
    return seen


def _close(client) -> None:
    """Send DISCONNECT (a no-op on a closed socket) and stop the network loop."""
    client.disconnect()
    client.loop_stop()


def _connection_until(data, client_id: str, connected: bool, *, budget_s: float = 60.0) -> dict:
    """GetConnection for ``client_id``, polled until it reports ``connected``."""
    deadline = time.monotonic() + budget_s
    while True:
        conn = data.get_connection(clientId=client_id)
        if conn.get("connected") is connected:
            return conn
        if time.monotonic() > deadline:
            raise AssertionError(f"GetConnection never reported connected={connected!r}: {conn!r}")
        time.sleep(2)


def _issue(ctx, iot, policy: str, workdir: str, label: str) -> tuple[str, str, str, str]:
    """An active certificate with ``policy`` attached, written to ``workdir``."""
    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = cert["certificateId"], cert["certificateArn"]
    ctx.on_cleanup(lambda: _remove_certificate(iot, cert_id, cert_arn, policy))
    iot.attach_policy(policyName=policy, target=cert_arn)
    cert_path = os.path.join(workdir, f"{label}.crt")
    key_path = os.path.join(workdir, f"{label}.key")
    with open(cert_path, "w") as fh:
        fh.write(cert["certificatePem"])
    with open(key_path, "w") as fh:
        fh.write(cert["keyPair"]["PrivateKey"])
    return cert_id, cert_arn, cert_path, key_path


@tags(
    "axis:rejection",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:native",
    "plane:data",
)
def run(ctx) -> None:
    """A certificate that held an MQTT session is refused once revoked: no CONNACK and no session,
    it cannot be set ACTIVE again, and another active certificate still connects as the same client.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/x509-client-certs.html
    """
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    client_id = ctx.unique_name("sim2real-revoked-")

    policy = ctx.unique_name("sim2real-revoked-connect-")
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "iot:Connect",
                "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:client/{client_id}",
            }
        ],
    }
    iot.create_policy(
        policyName=policy, policyDocument=json.dumps(document), tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException"))

    workdir = tempfile.mkdtemp(prefix="sim2real-revoked-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir))

    revoked_id, _revoked_arn, revoked_crt, revoked_key = _issue(ctx, iot, policy, workdir, "first")

    first = _session(ctx, host, client_id, revoked_crt, revoked_key)
    assert first["connack"] == 0, f"the active certificate was answered {first!r}, expected CONNACK 0"
    live = _connection_until(data, client_id, True)
    assert live["clientId"] == client_id, f"GetConnection named {live.get('clientId')!r}, expected {client_id!r}"
    _close(first["client"])
    ended = _connection_until(data, client_id, False)
    ended_at = ended.get("disconnectedSince")
    assert isinstance(ended_at, int) and ended_at > 0, f"a closed session reports disconnectedSince={ended_at!r}"

    iot.update_certificate(certificateId=revoked_id, newStatus="REVOKED")
    status = iot.describe_certificate(certificateId=revoked_id)["certificateDescription"]["status"]
    assert status == "REVOKED", f"DescribeCertificate reports {status!r} after the revocation"

    refused = _session(ctx, host, client_id, revoked_crt, revoked_key)
    outcome = (refused["connack"], refused["dropped"])
    assert outcome == (None, _CONNECTION_LOST), (
        f"connecting with the revoked certificate gave (connack, drop)={outcome!r}, expected the "
        f"broker to close the socket with no CONNACK: (None, {_CONNECTION_LOST})"
    )

    after = data.get_connection(clientId=client_id)
    assert after.get("connected") is False, f"GetConnection after the refused connect reports {after!r}"
    assert after.get("disconnectedSince") == ended_at, (
        f"disconnectedSince moved from {ended_at!r} to {after.get('disconnectedSince')!r}; "
        "the refused connect must not open a session"
    )

    code, message = _refusal(lambda: iot.update_certificate(certificateId=revoked_id, newStatus="ACTIVE"))
    assert (code, message) == (
        "CertificateStateException",
        "Not allowed to update from REVOKED status using UpdateCertificate call",
    ), f"reactivating the revoked certificate was refused with {(code, message)!r}"

    _other_id, _other_arn, other_crt, other_key = _issue(ctx, iot, policy, workdir, "second")
    twin = _session(ctx, host, client_id, other_crt, other_key)
    assert twin["connack"] == 0, f"an active certificate for the same client was answered {twin!r}"
    back = _connection_until(data, client_id, True)
    assert back.get("connectedSince", 0) > ended_at, (
        f"the new session reports connectedSince={back.get('connectedSince')!r}, not after {ended_at!r}"
    )
    _close(twin["client"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
