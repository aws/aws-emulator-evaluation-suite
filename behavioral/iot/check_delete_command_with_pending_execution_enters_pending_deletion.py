"""delete-command-with-pending-execution-enters-pending-deletion."""
from __future__ import annotations

import json
import os
import re
import shutil
import ssl
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-command-with-pending-execution-enters-pending-deletion"
GROUP = "command"
SERVICES = ["iot"]

_ENDED = ("SUCCEEDED", "FAILED", "REJECTED")

def _poll(read, done, *, budget_s: float):
    """Read until ``done`` holds or the budget ends; returns the last value read."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value) and time.monotonic() < deadline:
        time.sleep(2)
        value = read()
    return value


def _drop_thing(iot, name: str):
    def undo() -> None:
        try:
            iot.delete_thing(thingName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _retire_command(iot, command_id: str):
    """Delete the command unless it is already gone or already scheduled for deletion."""

    def undo() -> None:
        try:
            state = iot.get_command(commandId=command_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not state.get("pendingDeletion"):
            iot.delete_command(commandId=command_id)

    return undo


def _device(ctx, iot, thing: str):
    """Give the thing an active certificate allowed to connect as itself and publish command
    responses; returns the PEM paths."""
    issued = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = issued["certificateId"], issued["certificateArn"]
    ctx.on_cleanup(_drop_certificate(iot, cert_id))
    base = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{base}:client/{thing}"},
            {
                "Effect": "Allow",
                "Action": "iot:Publish",
                "Resource": f"{base}:topic/$aws/commands/things/{thing}/executions/*",
            },
        ],
    }
    policy = ctx.unique_name("sim2real-cmddev-")
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps(document),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: iot.delete_policy(policyName=policy))
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(lambda: iot.detach_policy(policyName=policy, target=cert_arn))
    folder = tempfile.mkdtemp(prefix="sim2real-cmddev-")
    ctx.on_cleanup(lambda: shutil.rmtree(folder))
    cert_path, key_path = os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem")
    with open(cert_path, "w") as fh:
        fh.write(issued["certificatePem"])
    with open(key_path, "w") as fh:
        fh.write(issued["keyPair"]["PrivateKey"])
    return cert_path, key_path


def _drop_certificate(iot, cert_id: str):
    def undo() -> None:
        iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=cert_id, forceDelete=True)

    return undo


def _report(ctx, endpoint: str, pems, thing: str, execution_id: str, status: str) -> None:
    """Connect over MQTT as the thing and publish its response to one command execution."""
    import paho.mqtt.client as mqtt

    try:
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=thing)
    except AttributeError:
        client = mqtt.Client(client_id=thing)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Non-HTTP data planes use TLS without verifying the server's identity.
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.load_cert_chain(certfile=pems[0], keyfile=pems[1])
    client.tls_set_context(tls)
    host, port = ctx.endpoint_host(endpoint, 8883)
    client.connect(host, port, keepalive=30)
    client.loop_start()
    try:
        topic = f"$aws/commands/things/{thing}/executions/{execution_id}/response/json"
        sent = client.publish(topic, json.dumps({"status": status}), qos=1)
        sent.wait_for_publish(timeout=20)
        assert sent.is_published(), f"the {status} response was not acknowledged by the broker"
    finally:
        client.disconnect()
        client.loop_stop()


def _drop_execution(iot, finish, execution_id: str, target_arn: str):
    """End the execution through its device's own report when it is still open, then delete it."""

    def undo() -> None:
        def read():
            try:
                return iot.get_command_execution(executionId=execution_id, targetArn=target_arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return None
                raise

        current = read()
        if current is None:
            return
        if current["status"] not in _ENDED:
            # A cloud-side TIMED_OUT stays open; only the device's report closes it.
            finish(execution_id)
            current = _poll(read, lambda e: e is None or e["status"] in _ENDED, budget_s=30)
            if current is None:
                return
        if current["status"] not in _ENDED:
            raise AssertionError(f"execution still {current['status']!r} after the device report")
        iot.delete_command_execution(executionId=execution_id, targetArn=target_arn)

    return undo


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "dp:native", "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteCommand on a command whose execution has not finished is accepted with 202 and the
    command turns pendingDeletion; the execution stays readable and its device can still finish it.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-create-manage.html
    """
    iot = ctx.client("iot")
    endpoint = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    jobs = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(endpoint))

    thing = ctx.unique_name("sim2real-cmdpend-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_drop_thing(iot, thing))
    arn_base = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    assert thing_arn == f"{arn_base}:thing/{thing}", "CreateThing's thingArn is not arn:aws:iot:<region>:<account>:thing/<name>"
    pems = _device(ctx, iot, thing)

    def finish(execution_id: str) -> None:
        _report(ctx, endpoint, pems, thing, execution_id, "SUCCEEDED")

    command_id = ctx.unique_name("sim2real-cmdpend-")
    command_arn = iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        payload={"content": b'{"step": "hold"}', "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["commandArn"]
    assert command_arn == f"{arn_base}:command/{command_id}", (
        "CreateCommand's commandArn is not arn:aws:iot:<region>:<account>:command/<id>"
    )
    ctx.on_cleanup(_retire_command(iot, command_id))

    execution_id = jobs.start_command_execution(
        commandArn=command_arn, targetArn=thing_arn, executionTimeoutSeconds=60
    )["executionId"]
    ctx.on_cleanup(_drop_execution(iot, finish, execution_id, thing_arn))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", execution_id), (
        "StartCommandExecution's executionId does not match [a-zA-Z0-9_-]{1,64}"
    )

    deleted = iot.delete_command(commandId=command_id)
    assert deleted["statusCode"] == 202, (
        f"DeleteCommand on a never-deprecated command answered {deleted['statusCode']!r}, not 202"
    )

    state = _poll(
        lambda: iot.get_command(commandId=command_id),
        lambda c: c.get("pendingDeletion") is True,
        budget_s=60,
    )
    assert state.get("pendingDeletion") is True, (
        f"the deleted command reports pendingDeletion={state.get('pendingDeletion')!r}"
    )
    assert state["commandArn"] == command_arn, "the pending-deletion command changed its ARN"

    execution = iot.get_command_execution(executionId=execution_id, targetArn=thing_arn)
    assert execution["executionId"] == execution_id, "the execution read back under another id"
    assert execution["commandArn"] == command_arn, (
        "the execution no longer names the command it was started from"
    )
    assert execution["targetArn"] == thing_arn, "the execution no longer names its target thing"

    # The device answers after the delete; the execution still reaches its terminal status.
    finish(execution_id)
    done = _poll(
        lambda: iot.get_command_execution(executionId=execution_id, targetArn=thing_arn),
        lambda e: e["status"] in _ENDED,
        budget_s=60,
    )
    assert done["status"] == "SUCCEEDED", (
        f"the device's SUCCEEDED report left the execution {done['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
