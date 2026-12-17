"""https-publish-to-the-shadow-update-topic-versions-the-shadow-and-drops-malformed-json."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
import urllib.parse

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "https-publish-to-the-shadow-update-topic-versions-the-shadow-and-drops-malformed-json"
GROUP = "shadow-over-https-publish"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _retire(iot, cert_id: str, cert_arn: str, policy: str) -> None:
    _teardown(lambda: iot.detach_policy(policyName=policy, target=cert_arn),
              "ResourceNotFoundException")()
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _post(ctx, host: str, pair: tuple[str, str], topic: str, body: bytes) -> tuple[int, dict]:
    """POST ``body`` to ``/topics/<topic>?qos=1`` on 8443, authenticated by the device certificate."""
    base, headers = ctx.endpoint_route(host, aws_port=8443)
    url = f"{base.rstrip('/')}/topics/{urllib.parse.quote(topic, safe='')}"
    try:
        resp = requests.post(url, params={"qos": "1"}, data=body, headers=headers, cert=pair,
                             verify=ctx.http_verify, timeout=30)
    except requests.RequestException as exc:
        raise AssertionError(f"the HTTPS publish could not be sent: {exc!r}") from exc
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, {"_raw": resp.text[:300]}


def _post_once_authorized(ctx, host, pair, topic, body) -> tuple[int, dict]:
    """The first publish after the policy attach, retried while the broker still answers 403."""
    status, doc = 0, {}
    for attempt in range(10):
        status, doc = _post(ctx, host, pair, topic, body)
        if status != 403:
            return status, doc
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the attached policy never authorised the publish: {status} {doc!r}")


def _shadow(data, thing: str) -> dict | None:
    try:
        return json.loads(data.get_thing_shadow(thingName=thing)["payload"].read())
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _await_version(data, thing: str, version: int, budget_s: float = 60.0) -> dict:
    """Poll GetThingShadow until the document reaches ``version``; raise if it never does."""
    deadline = time.monotonic() + budget_s
    doc = None
    while True:
        doc = _shadow(data, thing)
        if doc is not None and doc.get("version", 0) >= version:
            return doc
        if time.monotonic() > deadline:
            raise AssertionError(f"the shadow never reached version {version}: last read {doc!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A device's HTTPS publish to its shadow update topic creates and versions the shadow the data
    endpoint returns, with the delta computed, while a non-JSON publish adds no version.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/http.html
    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/device-shadow-mqtt.html
    """
    iot = ctx.client("iot")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))

    thing = ctx.unique_name("sim2real-shadowpub-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing),
                             "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: data.delete_thing_shadow(thingName=thing),
                             "ResourceNotFoundException"))
    topic = f"$aws/things/{thing}/shadow/update"

    policy = ctx.unique_name("sim2real-shadowpub-pol-")
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "iot:Publish",
                           "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/{topic}"}],
        }),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy),
                             "ResourceNotFoundException"))
    cert = iot.create_keys_and_certificate(setAsActive=True)
    ctx.on_cleanup(_teardown(
        lambda cid=cert["certificateId"], arn=cert["certificateArn"]: _retire(iot, cid, arn, policy),
        "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=cert["certificateArn"])

    workdir = tempfile.mkdtemp(prefix="sim2real-shadowpub-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))
    pair = (os.path.join(workdir, "cert.pem"), os.path.join(workdir, "key.pem"))
    with open(pair[0], "w") as fh:
        fh.write(cert["certificatePem"])
    with open(pair[1], "w") as fh:
        fh.write(cert["keyPair"]["PrivateKey"])

    code, message = _refusal(lambda: data.get_thing_shadow(thingName=thing))
    assert code == "ResourceNotFoundException", (
        f"reading the shadow before any publish answered {code!r}: {message!r}"
    )
    assert (message.startswith("No shadow exists with name: '") and message.endswith("'")
            and thing in message), (
        f"the not-found message does not name the thing: {message!r}"
    )

    reported = {"mode": "idle", "level": 3}
    status, body = _post_once_authorized(
        ctx, host, pair, topic, json.dumps({"state": {"reported": reported}}).encode())
    assert status == 200 and body.get("message") == "OK", (
        f"the first shadow update publish answered {status}: {body!r}"
    )
    first = _await_version(data, thing, 1)
    assert first["version"] == 1 and first["state"] == {"reported": reported}, (
        f"after one published update the shadow reads {first!r}"
    )

    status, body = _post(ctx, host, pair, topic, b"mode=eco")
    assert status == 200 and body.get("message") == "OK", (
        f"the non-JSON publish was answered {status}: {body!r}"
    )
    status, body = _post(ctx, host, pair, topic,
                         json.dumps({"state": {"desired": {"mode": "eco"}}}).encode())
    assert status == 200 and body.get("message") == "OK", (
        f"the desired-state publish answered {status}: {body!r}"
    )
    # Ordering control: the non-JSON publish went first, so the valid one lands at exactly 2.
    second = _await_version(data, thing, 2)
    assert second["version"] == 2, (
        f"the desired-state update after the non-JSON publish is version {second['version']}"
    )
    assert second["state"] == {"desired": {"mode": "eco"}, "reported": reported,
                               "delta": {"mode": "eco"}}, (
        f"after the desired-state publish the shadow reads {second['state']!r}"
    )

    # A later valid update lands at exactly 3: the non-JSON publish never took a version.
    status, body = _post(ctx, host, pair, topic,
                         json.dumps({"state": {"reported": {"mode": "eco"}}}).encode())
    assert status == 200 and body.get("message") == "OK", (
        f"the reported-state publish answered {status}: {body!r}"
    )
    third = _await_version(data, thing, 3)
    assert third["version"] == 3 and third["state"] == {
        "desired": {"mode": "eco"}, "reported": {"mode": "eco", "level": 3}}, (
        f"after the third valid update the shadow reads {third!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
