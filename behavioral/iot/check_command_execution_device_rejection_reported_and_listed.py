"""command-execution-device-rejection-reported-and-listed."""
from __future__ import annotations

import json
import os
import shutil
import ssl
import tempfile
import threading
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "command-execution-device-rejection-reported-and-listed"
GROUP = "commands"
SERVICES = ["iot"]

_REASON_CODE = "UNSUPPORTED_OPERATION"
_REASON_TEXT = "firmware lacks the requested routine"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, budget_s: float):
    """Re-read until ``done`` holds; raise with the last answer when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


class _Device:
    """One MQTT connection under a thing's certificate that records what it receives per topic."""

    def __init__(self, client_id: str, cert_pem: str, key_pem: str):
        import paho.mqtt.client as mqtt

        self._dir = tempfile.mkdtemp(prefix="sim2real-device-")
        self._cert = os.path.join(self._dir, "cert.pem")
        self._key = os.path.join(self._dir, "key.pem")
        with open(self._cert, "w") as fh:
            fh.write(cert_pem)
        with open(self._key, "w") as fh:
            fh.write(key_pem)
        self._lock = threading.Lock()
        self._inbox: dict[str, list] = {}
        self._ready = threading.Event()
        self._granted = threading.Event()
        self._mqtt = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
        self._mqtt.on_connect = lambda *_a, **_k: self._ready.set()
        self._mqtt.on_subscribe = lambda *_a, **_k: self._granted.set()
        self._mqtt.on_message = self._keep

    def _keep(self, _client, _userdata, msg) -> None:
        with self._lock:
            self._inbox.setdefault(msg.topic, []).append(json.loads(msg.payload))

    def connect(self, host: str, port: int) -> None:
        # MQTT over TLS without verifying the broker's identity; the device authenticates by certificate.
        self._mqtt.tls_set(cert_reqs=ssl.CERT_NONE, certfile=self._cert, keyfile=self._key)
        self._mqtt.tls_insecure_set(True)
        self._mqtt.connect(host, port, keepalive=60)
        self._mqtt.loop_start()
        if not self._ready.wait(30):
            raise AssertionError(f"MQTT CONNACK not received from {host}:{port} within 30s")

    def subscribe(self, topic_filter: str) -> None:
        self._granted.clear()
        self._mqtt.subscribe(topic_filter, qos=1)
        if not self._granted.wait(30):
            raise AssertionError(f"SUBACK for {topic_filter!r} not received within 30s")

    def publish(self, topic: str, body: dict) -> None:
        info = self._mqtt.publish(topic, json.dumps(body), qos=1)
        info.wait_for_publish(timeout=30)
        if not info.is_published():
            raise AssertionError(f"PUBACK for {topic!r} not received within 30s")

    def received(self, topic: str) -> list:
        with self._lock:
            return list(self._inbox.get(topic, []))

    def close(self) -> None:
        self._mqtt.loop_stop()
        self._mqtt.disconnect()
        shutil.rmtree(self._dir, ignore_errors=True)


def _retire_certificate(iot, cert_id: str) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _listed_rejected(iot, target_arn: str) -> set:
    """Every execution id ListCommandExecutions files under REJECTED for this device, all pages."""
    ids, token = set(), None
    while True:
        kwargs = {"targetArn": target_arn, "status": "REJECTED", "startedTimeFilter": {"after": "2020-01-01T00:00"}}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_command_executions(**kwargs)
        ids.update(e["executionId"] for e in page["commandExecutions"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:happy-path", "cap:c4", "cap:c6", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """A device's MQTT REJECTED report ends a command execution: GetCommandExecution reads REJECTED with
    the device's statusReason and a completedAt, and ListCommandExecutions files it under REJECTED.
    """
    iot = ctx.client("iot")
    prefix = f"arn:aws:iot:{ctx.region}:{ctx.account}"

    thing = ctx.unique_name("sim2real-rejector-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    creds = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = creds["certificateId"], creds["certificateArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, cert_id), "ResourceNotFoundException"))

    policy = ctx.unique_name("sim2real-rejector-policy-")
    commands = f"$aws/commands/things/{thing}/executions"
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{prefix}:client/{thing}"},
                {"Effect": "Allow", "Action": "iot:Publish", "Resource": f"{prefix}:topic/{commands}/*"},
                {"Effect": "Allow", "Action": "iot:Receive", "Resource": f"{prefix}:topic/{commands}/*"},
                {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": f"{prefix}:topicfilter/{commands}/*"},
            ],
        }),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(
        _teardown(lambda: iot.detach_policy(policyName=policy, target=cert_arn), "ResourceNotFoundException")
    )
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn),
            "ResourceNotFoundException",
        )
    )

    command_id = ctx.unique_name("sim2real-reject-cmd-")
    command_arn = iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        payload={"content": b'{"op": "calibrate"}', "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["commandArn"]
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_command(commandId=command_id), "ResourceNotFoundException")
    )

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    jobs = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(host))

    device = _Device(thing, creds["certificatePem"], creds["keyPair"]["PrivateKey"])
    ctx.on_cleanup(device.close)
    device.connect(*ctx.endpoint_host(host, 8883))
    device.subscribe(f"{commands}/+/response/accepted/json")

    execution_id = jobs.start_command_execution(
        commandArn=command_arn, targetArn=thing_arn, executionTimeoutSeconds=120
    )["executionId"]
    ctx.on_cleanup(
        _teardown(
            lambda: iot.delete_command_execution(executionId=execution_id, targetArn=thing_arn),
            "ResourceNotFoundException",
        )
    )
    response = f"{commands}/{execution_id}/response/json"
    # Ends the execution if the check stops before the device does, so its delete is accepted.
    ctx.on_cleanup(lambda: device.publish(response, {"status": "FAILED"}))

    device.publish(response, {
        "status": "REJECTED",
        "statusReason": {"reasonCode": _REASON_CODE, "reasonDescription": _REASON_TEXT},
    })
    rejected = _wait_for(
        lambda: iot.get_command_execution(executionId=execution_id, targetArn=thing_arn),
        lambda e: e["status"] not in ("CREATED", "IN_PROGRESS"),
        budget_s=60,
    )
    assert rejected["status"] == "REJECTED", f"execution ended as {rejected['status']!r}, not REJECTED"
    assert rejected.get("statusReason") == {
        "reasonCode": _REASON_CODE, "reasonDescription": _REASON_TEXT,
    }, f"statusReason after the device's report was {rejected.get('statusReason')!r}"
    assert "completedAt" in rejected, f"a REJECTED execution carries no completedAt: {sorted(rejected)!r}"

    listed = _wait_for(lambda: _listed_rejected(iot, thing_arn), bool, budget_s=60)
    assert listed == {execution_id}, (
        f"status=REJECTED listed {len(listed)} execution(s) for the device, this one in it: {execution_id in listed}"
    )
    accepted = device.received(f"{commands}/{execution_id}/response/accepted/json")
    assert len(accepted) == 1, f"expected the REJECTED report acknowledged once, got {accepted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
