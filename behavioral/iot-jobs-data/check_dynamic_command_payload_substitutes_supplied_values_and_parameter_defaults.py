"""dynamic-command-payload-substitutes-supplied-values-and-parameter-defaults."""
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

CHECK = "dynamic-command-payload-substitutes-supplied-values-and-parameter-defaults"
GROUP = "commands"
SERVICES = ["iot-jobs-data"]

_PLACEHOLDER = "${aws:iot:commandexecution::parameter:%s}"
_TERMINAL = {"SUCCEEDED", "FAILED", "REJECTED", "TIMED_OUT"}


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


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _retire_certificate(iot, cert_id: str) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _detach_device(iot, thing: str, cert_arn: str) -> None:
    """Detach the certificate and wait until the thing no longer lists it, so the thing deletes."""
    iot.detach_thing_principal(thingName=thing, principal=cert_arn)
    for attempt in range(10):
        if cert_arn not in iot.list_thing_principals(thingName=thing).get("principals", []):
            return
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError(f"the certificate was still attached to thing {thing!r} after detaching")


def _settle_and_delete(iot, device, topics: str, execution_id: str, thing_arn: str) -> None:
    """Report a still-open execution as finished from the device, then delete it once terminal."""
    for attempt in range(10):
        status = iot.get_command_execution(executionId=execution_id, targetArn=thing_arn)["status"]
        if status in _TERMINAL:
            iot.delete_command_execution(executionId=execution_id, targetArn=thing_arn)
            return
        if attempt == 0:
            device.client.publish(
                f"{topics}/{execution_id}/response/json", json.dumps({"status": "SUCCEEDED"}), qos=1
            ).wait_for_publish(timeout=15)
        time.sleep(2.0)
    raise AssertionError(f"execution {execution_id!r} never became terminal during cleanup")


class _Device:
    """An MQTT session that records each command request it receives, keyed by execution id."""

    def __init__(self, client_id: str):
        import paho.mqtt.client as mqtt

        self.requests: dict[str, bytes] = {}
        self._lock = threading.Lock()
        self._connected = threading.Event()
        self._subscribed = threading.Event()
        self._rc = None
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
        self.client.on_connect = self._on_connect
        self.client.on_subscribe = self._on_subscribe
        self.client.on_message = self._on_message

    def _on_connect(self, _c, _u, _flags, reason_code, _props):
        self._rc = reason_code
        if not reason_code.is_failure:
            self._connected.set()

    def _on_subscribe(self, _c, _u, _mid, reason_codes, _props):
        if reason_codes and not reason_codes[0].is_failure:
            self._subscribed.set()

    def _on_message(self, _c, _u, msg):
        # $aws/commands/things/<thing>/executions/<id>/request/json
        parts = msg.topic.split("/")
        with self._lock:
            self.requests[parts[5]] = msg.payload

    def connect(self, host: str, port: int, tls: ssl.SSLContext) -> None:
        self.client.tls_set_context(tls)
        # A just-attached policy can take a few seconds to authorize the connection.
        for attempt in range(8):
            self._connected.clear()
            self.client.connect(host, port, keepalive=30)
            self.client.loop_start()
            if self._connected.wait(timeout=10):
                return
            self.client.loop_stop()
            self.client.disconnect()
            time.sleep(min(2.0, 0.5 * (attempt + 1)))
        raise AssertionError(f"MQTT connection to {host}:{port} was never accepted (last {self._rc!r})")

    def subscribe(self, topic: str) -> None:
        self.client.subscribe(topic, qos=1)
        if not self._subscribed.wait(timeout=15):
            raise AssertionError(f"subscription to {topic!r} was never acknowledged")

    def request_for(self, execution_id: str, budget_s: float) -> bytes:
        deadline = time.monotonic() + budget_s
        while True:
            with self._lock:
                got = self.requests.get(execution_id)
            if got is not None:
                return got
            if time.monotonic() > deadline:
                with self._lock:
                    seen = sorted(self.requests)
                raise AssertionError(
                    f"no request for execution {execution_id!r} reached the device in {budget_s}s; "
                    f"requests seen for {len(seen)} other execution(s)"
                )
            time.sleep(0.5)

    def close(self) -> None:
        self.client.disconnect()
        self.client.loop_stop()


def _await_status(iot, execution_id: str, thing_arn: str, want: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = iot.get_command_execution(executionId=execution_id, targetArn=thing_arn)
        if got["status"] == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"execution {execution_id!r} stayed {got['status']!r}, never reached {want!r}"
            )
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """A dynamic command's request reaching the device carries each supplied parameter value in
    its placeholder, and a parameter the execution leaves out carries its declared default value.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-create-manage.html
    """
    iot = ctx.client("iot")
    scenario = CHECK
    thing = ctx.unique_name("sim2real-behav-ijd-dyn-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    keys = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = keys["certificateId"], keys["certificateArn"]
    ctx.on_cleanup(
        _teardown(lambda: _retire_certificate(iot, cert_id), "ResourceNotFoundException")
    )

    prefix = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    topics = f"$aws/commands/things/{thing}/executions"
    policy_name = ctx.unique_name("sim2real-behav-ijd-dyn-")
    iot.create_policy(
        policyName=policy_name,
        policyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{prefix}:client/{thing}"},
                {"Effect": "Allow", "Action": "iot:Subscribe",
                 "Resource": f"{prefix}:topicfilter/{topics}/*"},
                {"Effect": "Allow", "Action": ["iot:Receive", "iot:Publish"],
                 "Resource": f"{prefix}:topic/{topics}/*"},
            ],
        }),
        tags=[{"Key": "sim2real", "Value": scenario}],
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_policy(policyName=policy_name), "ResourceNotFoundException")
    )
    iot.attach_policy(policyName=policy_name, target=cert_arn)
    ctx.on_cleanup(
        _teardown(lambda: iot.detach_policy(policyName=policy_name, target=cert_arn),
                  "ResourceNotFoundException")
    )
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(
        _teardown(lambda: _detach_device(iot, thing, cert_arn), "ResourceNotFoundException")
    )

    command_id = ctx.unique_name("sim2real-behav-ijd-dyn-")
    command_arn = iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        payloadTemplate=json.dumps({"mode": _PLACEHOLDER % "mode", "label": _PLACEHOLDER % "label"}),
        preprocessor={"awsJsonSubstitution": {"outputFormat": "JSON"}},
        mandatoryParameters=[
            {"name": "mode", "type": "STRING", "defaultValue": {"S": "eco"}},
            {"name": "label", "type": "STRING", "defaultValue": {"S": "unnamed"}},
        ],
        tags=[{"Key": "sim2real", "Value": scenario}],
    )["commandArn"]
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_command(commandId=command_id), "ResourceNotFoundException")
    )

    endpoint = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    jobs_data = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(endpoint))

    workdir = tempfile.mkdtemp(prefix="sim2real-ijd-dyn-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir))
    cert_path = os.path.join(workdir, "device.pem")
    key_path = os.path.join(workdir, "device.key")
    with open(cert_path, "w") as fh:
        fh.write(keys["certificatePem"])
    with open(key_path, "w") as fh:
        fh.write(keys["keyPair"]["PrivateKey"])
    tls = _ssl_context(ctx.http_verify)
    tls.load_cert_chain(cert_path, key_path)

    device = _Device(thing)
    device.connect(*ctx.endpoint_host(endpoint, 8883), tls)
    ctx.on_cleanup(device.close)
    device.subscribe(f"{topics}/+/request/json")

    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left / 4))

    # Every value this run supplies is unique to it, so only a real substitution can echo it.
    full_label = ctx.unique_name("hall-")
    full_id = jobs_data.start_command_execution(
        targetArn=thing_arn, commandArn=command_arn, executionTimeoutSeconds=60,
        parameters={"mode": {"S": "boost"}, "label": {"S": full_label}},
    )["executionId"]
    ctx.on_cleanup(_teardown(
        lambda: _settle_and_delete(iot, device, topics, full_id, thing_arn),
        "ResourceNotFoundException",
    ))
    full = json.loads(device.request_for(full_id, budget))
    assert full == {"mode": "boost", "label": full_label}, (
        f"the request for the fully supplied execution carried {full!r}, expected mode 'boost' "
        f"and the supplied label"
    )

    partial_label = ctx.unique_name("porch-")
    partial_id = jobs_data.start_command_execution(
        targetArn=thing_arn, commandArn=command_arn, executionTimeoutSeconds=60,
        parameters={"label": {"S": partial_label}},
    )["executionId"]
    ctx.on_cleanup(_teardown(
        lambda: _settle_and_delete(iot, device, topics, partial_id, thing_arn),
        "ResourceNotFoundException",
    ))
    partial = json.loads(device.request_for(partial_id, budget))
    assert partial == {"mode": "eco", "label": partial_label}, (
        f"the request for the execution without 'mode' carried {partial!r}, expected the declared "
        f"default 'eco' and the supplied label"
    )

    for execution_id in (full_id, partial_id):
        device.client.publish(
            f"{topics}/{execution_id}/response/json", json.dumps({"status": "SUCCEEDED"}), qos=1
        ).wait_for_publish(timeout=15)
    for execution_id in (full_id, partial_id):
        done = _await_status(iot, execution_id, thing_arn, "SUCCEEDED", budget)
        assert done["commandArn"] == command_arn and done["targetArn"] == thing_arn, (
            f"execution {execution_id!r} read back under another command or target: "
            f"command matches {done['commandArn'] == command_arn}, "
            f"target matches {done['targetArn'] == thing_arn}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
