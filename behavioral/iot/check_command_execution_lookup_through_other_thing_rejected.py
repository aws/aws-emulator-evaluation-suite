"""command-execution-lookup-through-other-thing-rejected."""
from __future__ import annotations

import json
import ssl
import tempfile
import threading
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "command-execution-lookup-through-other-thing-rejected"
GROUP = "commands"
SERVICES = ["iot"]

_SINCE = "2024-01-01T00:00"
_DEVICE_TERMINAL = ("SUCCEEDED", "FAILED", "REJECTED")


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


def _refusal(fn):
    """The (code, message) ``fn`` was refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the lookup to be refused, but it succeeded: {result!r}")


def _delete_thing(iot, name):
    """Delete a thing, waiting out the asynchronous detach of its certificate."""
    for attempt in range(8):
        try:
            iot.delete_thing(thingName=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 8))


def _delete_certificate(iot, cert_id):
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _execution_ids(iot, target_arn):
    """Every execution id listed for ``target_arn``, across all pages."""
    ids, token = [], None
    while True:
        kwargs = {"targetArn": target_arn, "startedTimeFilter": {"after": _SINCE}, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_command_executions(**kwargs)
        ids.extend(e["executionId"] for e in page.get("commandExecutions", []))
        token = page.get("nextToken")
        if not token:
            return ids


def _wait_settled(iot, execution_id, target_arn, budget_s):
    """Poll the execution until it reaches a status only the device sets; return the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        last = iot.get_command_execution(executionId=execution_id, targetArn=target_arn)
        if last["status"] in _DEVICE_TERMINAL:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {last['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _answer(device, thing_name, execution_id):
    """The device publishes SUCCEEDED on the execution's response topic and waits for the PUBACK."""
    info = device.publish(
        f"$aws/commands/things/{thing_name}/executions/{execution_id}/response/json",
        json.dumps({"status": "SUCCEEDED"}),
        qos=1,
    )
    info.wait_for_publish(timeout=15)
    if not info.is_published():
        raise AssertionError("IoT Core never acknowledged the device's command response")


def _close_and_delete(iot, device, thing_name, execution_id, target_arn):
    """Only a device-settled execution can be deleted: answer it if still open, then delete it."""
    status = iot.get_command_execution(executionId=execution_id, targetArn=target_arn)["status"]
    if status not in _DEVICE_TERMINAL:
        _answer(device, thing_name, execution_id)
        _wait_settled(iot, execution_id, target_arn, 30.0)
    iot.delete_command_execution(executionId=execution_id, targetArn=target_arn)


def _connect_device(ctx, endpoint, thing_name, cert_pem, key_pem):
    """An MQTT client connected as ``thing_name`` with the thing's own certificate."""
    import paho.mqtt.client as mqtt

    workdir = Path(tempfile.mkdtemp(prefix="sim2real-cmdx-"))
    cert_path, key_path = workdir / "device.pem", workdir / "device.key"
    cert_path.write_text(cert_pem)
    key_path.write_text(key_pem)

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    connected = threading.Event()
    device = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=thing_name)
    device.on_connect = lambda client, userdata, flags, reason, props: (
        connected.set() if not reason.is_failure else None
    )
    device.tls_set_context(tls)
    # A new certificate and policy can take a few seconds to be honoured at connect.
    for attempt in range(6):
        device.connect(*ctx.endpoint_host(endpoint, 8883), keepalive=30)
        device.loop_start()
        if connected.wait(timeout=10):
            return device
        device.loop_stop()
        device.disconnect()
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the device never completed its MQTT connection to IoT Core")


def _disconnect(device):
    device.disconnect()
    device.loop_stop()


@tags(
    "axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes",
    "dp:native", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """A command execution is found only through the thing it targets: the same id through another
    thing, or an unknown id through its own thing, fails ResourceNotFoundException, and the
    execution lists under its own thing alone, where the device's answer settles it."""
    iot = ctx.client("iot")

    owner = ctx.unique_name("sim2real-behav-cmdx-owner-")
    owner_arn = iot.create_thing(thingName=owner)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_thing(iot, owner), "ResourceNotFoundException"))

    bystander = ctx.unique_name("sim2real-behav-cmdx-other-")
    bystander_arn = iot.create_thing(thingName=bystander)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_thing(iot, bystander), "ResourceNotFoundException"))

    command_id = ctx.unique_name("sim2real-behav-cmdx-")
    command_arn = iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        payload={"content": json.dumps({"op": "identify"}).encode(), "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["commandArn"]
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_command(commandId=command_id), "ResourceNotFoundException")
    )

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = cert["certificateId"], cert["certificateArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_certificate(iot, cert_id), "ResourceNotFoundException"))

    topic_base = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    policy_name = ctx.unique_name("sim2real-behav-cmdx-device-")
    iot.create_policy(
        policyName=policy_name,
        policyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{topic_base}:client/{owner}"},
                {
                    "Effect": "Allow",
                    "Action": "iot:Publish",
                    "Resource": f"{topic_base}:topic/$aws/commands/things/{owner}/executions/*/response/json",
                },
            ],
        }),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_policy(policyName=policy_name), "ResourceNotFoundException")
    )
    iot.attach_policy(policyName=policy_name, target=cert_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: iot.detach_policy(policyName=policy_name, target=cert_arn),
            "ResourceNotFoundException",
        )
    )
    iot.attach_thing_principal(thingName=owner, principal=cert_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: iot.detach_thing_principal(thingName=owner, principal=cert_arn),
            "ResourceNotFoundException",
        )
    )

    endpoint = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    device = _connect_device(ctx, endpoint, owner, cert["certificatePem"], cert["keyPair"]["PrivateKey"])
    ctx.on_cleanup(lambda: _disconnect(device))

    jobs_data = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(endpoint))
    execution_id = jobs_data.start_command_execution(
        targetArn=owner_arn, commandArn=command_arn, executionTimeoutSeconds=120
    )["executionId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _close_and_delete(iot, device, owner, execution_id, owner_arn),
            "ResourceNotFoundException",
        )
    )

    # Positive control: the execution is readable through the thing it targets.
    found = iot.get_command_execution(executionId=execution_id, targetArn=owner_arn)
    assert (found["executionId"], found["targetArn"], found["commandArn"]) == (
        execution_id, owner_arn, command_arn
    ), f"own-thing lookup returned {found!r}"

    got = _refusal(lambda: iot.get_command_execution(executionId=execution_id, targetArn=bystander_arn))
    assert got == ("ResourceNotFoundException", f"Command execution {execution_id} cannot be found."), (
        f"lookup through another thing gave {got!r}"
    )

    unknown_id = ctx.unique_name("sim2real-nx-")
    got = _refusal(lambda: iot.get_command_execution(executionId=unknown_id, targetArn=owner_arn))
    assert got == ("ResourceNotFoundException", f"Command execution {unknown_id} cannot be found."), (
        f"lookup of an unknown id gave {got!r}"
    )

    _answer(device, owner, execution_id)
    left = ctx.time_left()
    final = _wait_settled(iot, execution_id, owner_arn, 60.0 if left is None else min(60.0, left - 60))
    assert final["status"] == "SUCCEEDED", f"the answered execution ended {final['status']!r}"

    # Independent read: the refused lookups neither moved nor copied the execution.
    owner_ids = _execution_ids(iot, owner_arn)
    assert owner_ids == [execution_id], f"own thing lists {owner_ids!r}, expected only {execution_id!r}"
    bystander_ids = _execution_ids(iot, bystander_arn)
    assert bystander_ids == [], f"the other thing lists executions it never ran: {bystander_ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
