"""list-command-executions-timed-out-filter-follows-device-override."""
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

CHECK = "list-command-executions-timed-out-filter-follows-device-override"
GROUP = "commands"
SERVICES = ["iot"]

_SINCE = "2020-01-01T00:00"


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


def _listed(iot, target_arn: str, status: str) -> set:
    """Every execution id ListCommandExecutions returns for this device in ``status``, all pages."""
    ids, token = set(), None
    while True:
        kwargs = {"targetArn": target_arn, "status": status, "startedTimeFilter": {"after": _SINCE}}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_command_executions(**kwargs)
        ids.update(e["executionId"] for e in page["commandExecutions"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:happy-path", "cap:c2", "cap:c4", "cap:c6", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """An unanswered execution is listed under status TIMED_OUT while its answered twin is listed under
    SUCCEEDED; the device's late SUCCEEDED report then moves it out of the TIMED_OUT listing.
    """
    iot = ctx.client("iot")
    prefix = f"arn:aws:iot:{ctx.region}:{ctx.account}"

    thing = ctx.unique_name("sim2real-latecomer-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    creds = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = creds["certificateId"], creds["certificateArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, cert_id), "ResourceNotFoundException"))

    policy = ctx.unique_name("sim2real-latecomer-policy-")
    commands = f"$aws/commands/things/{thing}/executions"
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{prefix}:client/{thing}"},
                {"Effect": "Allow", "Action": ["iot:Publish", "iot:Receive"], "Resource": f"{prefix}:topic/{commands}/*"},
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

    command_id = ctx.unique_name("sim2real-late-cmd-")
    command_arn = iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        payload={"content": b'{"op": "sample"}', "contentType": "application/json"},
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

    started = {}
    for label, timeout_s in (("silent", 10), ("answered", 300)):
        eid = jobs.start_command_execution(
            commandArn=command_arn, targetArn=thing_arn, executionTimeoutSeconds=timeout_s
        )["executionId"]
        started[label] = eid
        ctx.on_cleanup(
            _teardown(
                lambda eid=eid: iot.delete_command_execution(executionId=eid, targetArn=thing_arn),
                "ResourceNotFoundException",
            )
        )
        # Ends the execution if the check stops before the device does, so its delete is accepted.
        ctx.on_cleanup(lambda eid=eid: device.publish(f"{commands}/{eid}/response/json", {"status": "FAILED"}))
    silent, answered = started["silent"], started["answered"]

    device.publish(f"{commands}/{answered}/response/json", {"status": "SUCCEEDED"})
    timed_out = _wait_for(
        lambda: iot.get_command_execution(executionId=silent, targetArn=thing_arn),
        lambda e: e["status"] not in ("CREATED", "IN_PROGRESS"),
        budget_s=90,
    )
    assert timed_out["status"] == "TIMED_OUT", f"the unanswered execution became {timed_out['status']!r}"
    assert timed_out.get("statusReason", {}).get("reasonCode") == "$NO_RESPONSE_FROM_DEVICE", (
        f"a timeout set by AWS IoT carried statusReason {timed_out.get('statusReason')!r}"
    )

    listed = _wait_for(lambda: _listed(iot, thing_arn, "TIMED_OUT"), bool, budget_s=60)
    assert listed == {silent}, f"status=TIMED_OUT listed {len(listed)} execution(s), silent one in it: {silent in listed}"
    done = _wait_for(lambda: _listed(iot, thing_arn, "SUCCEEDED"), bool, budget_s=60)
    assert done == {answered}, f"status=SUCCEEDED listed {len(done)} execution(s), answered one in it: {answered in done}"

    # A timeout AWS IoT set is not terminal: the device may still report the outcome.
    device.publish(f"{commands}/{silent}/response/json", {"status": "SUCCEEDED"})
    overridden = _wait_for(
        lambda: iot.get_command_execution(executionId=silent, targetArn=thing_arn),
        lambda e: e["status"] != "TIMED_OUT",
        budget_s=60,
    )
    assert overridden["status"] == "SUCCEEDED", f"the late report left the execution {overridden['status']!r}"
    assert "completedAt" in overridden, f"the overridden execution carries no completedAt: {sorted(overridden)!r}"

    both = _wait_for(lambda: _listed(iot, thing_arn, "SUCCEEDED"), lambda s: len(s) == 2, budget_s=60)
    assert both == {silent, answered}, f"status=SUCCEEDED listed {len(both)} execution(s) after the late report"
    left = _wait_for(lambda: _listed(iot, thing_arn, "TIMED_OUT"), lambda s: not s, budget_s=60)
    assert left == set(), f"status=TIMED_OUT still listed {len(left)} execution(s) after the late report"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
