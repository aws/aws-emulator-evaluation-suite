"""device-certificate-shadow-update-over-https-merges-and-versions-the-named-shadow."""
from __future__ import annotations

import json
import os
import shutil
import socket
import tempfile
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "device-certificate-shadow-update-over-https-merges-and-versions-the-named-shadow"
GROUP = "device-shadow"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _resolvable(ctx, host: str, port: int) -> str:
    """The published data host once it resolves; a newly described endpoint can lag in DNS."""
    last = None
    for _ in range(25):
        try:
            socket.getaddrinfo(*ctx.endpoint_host(host, port))
            return host
        except OSError as exc:
            last = exc
            time.sleep(2)
    raise AssertionError(f"the published data endpoint never resolved: {last!r}")


def _retire_certificate(iot, cert_id: str, cert_arn: str, policy: str) -> None:
    """Detach the policy, deactivate and delete the certificate."""
    try:
        iot.detach_policy(policyName=policy, target=cert_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


class _Device:
    """The device side: HTTPS calls to the shadow endpoint authenticated by its own certificate."""

    def __init__(self, ctx, host: str, cert_path: str, key_path: str, thing: str, shadow: str):
        self.ctx = ctx
        self.base, self.headers = ctx.endpoint_route(host, aws_port=8443)
        self.cert = (cert_path, key_path)
        self.path = f"/things/{thing}/shadow"
        self.params = {"name": shadow}

    def call(self, method: str, body: dict | None = None) -> tuple[int, dict]:
        data = None if body is None else json.dumps(body).encode()
        try:
            resp = requests.request(
                method, self.base.rstrip("/") + self.path, params=self.params, data=data,
                headers=self.headers, cert=self.cert, verify=self.ctx.http_verify, timeout=30,
            )
        except requests.RequestException as exc:
            raise AssertionError(
                f"the shadow endpoint could not be reached over mutual TLS: {exc!r}"
            ) from exc
        try:
            parsed = resp.json() if resp.content else {}
        except ValueError:
            parsed = {"_raw": resp.text[:300]}
        return resp.status_code, parsed

    def call_once_authorized(self, method: str, body: dict) -> tuple[int, dict]:
        """The first call after the policy attach, retried while the broker still answers 403."""
        status, doc = 0, {}
        for attempt in range(10):
            status, doc = self.call(method, body)
            if status != 403:
                return status, doc
            time.sleep(min(2 ** attempt, 8))
        raise AssertionError(f"the attached policy never authorised the device: {status} {doc!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A device updating its named shadow over HTTPS with its own certificate gets a merged
    document whose version advances once per update, and a null removes only its own key.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/device-shadow-rest-api.html
    """
    iot = ctx.client("iot")
    host = _resolvable(
        ctx, iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"], 8443)
    shadow_api = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))

    thing = ctx.unique_name("sim2real-shadowhttps-")
    shadow = "settings"
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    thing_arn = iot.describe_thing(thingName=thing)["thingArn"]

    policy = ctx.unique_name("sim2real-shadowhttps-pol-")
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["iot:GetThingShadow", "iot:UpdateThingShadow", "iot:DeleteThingShadow"],
                "Resource": [f"{thing_arn}/{shadow}"],
            }],
        }),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException"))

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = cert["certificateId"], cert["certificateArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, cert_id, cert_arn, policy),
                             "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=cert_arn)

    workdir = tempfile.mkdtemp(prefix="sim2real-shadowhttps-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))
    cert_path, key_path = os.path.join(workdir, "cert.pem"), os.path.join(workdir, "key.pem")
    with open(cert_path, "w") as fh:
        fh.write(cert["certificatePem"])
    with open(key_path, "w") as fh:
        fh.write(cert["keyPair"]["PrivateKey"])

    device = _Device(ctx, host, cert_path, key_path, thing, shadow)
    ctx.on_cleanup(_teardown(
        lambda: shadow_api.delete_thing_shadow(thingName=thing, shadowName=shadow),
        "ResourceNotFoundException"))

    status, first = device.call_once_authorized(
        "POST", {"state": {"desired": {"mode": "eco", "fan": 3}}})
    assert status == 200, f"first shadow update answered {status}: {first!r}"
    assert first.get("version") == 1, f"a new shadow's first update has version {first.get('version')!r}"
    assert first["state"] == {"desired": {"mode": "eco", "fan": 3}}, (
        f"the update response echoed state {first['state']!r}"
    )

    status, second = device.call("POST", {"state": {"reported": {"mode": "boost"}}, "version": 1})
    assert status == 200, f"a reported update at the current version answered {status}: {second!r}"
    assert second.get("version") == 2, f"the second update produced version {second.get('version')!r}"

    status, third = device.call("POST", {"state": {"desired": {"fan": None}}})
    assert status == 200, f"a null desired key answered {status}: {third!r}"
    assert third.get("version") == 3, f"the third update produced version {third.get('version')!r}"

    status, doc = device.call("GET")
    assert status == 200, f"the device's own shadow read answered {status}: {doc!r}"
    assert doc.get("version") == 3, f"the device read version {doc.get('version')!r}, expected 3"
    assert doc["state"] == {
        "desired": {"mode": "eco"}, "reported": {"mode": "boost"}, "delta": {"mode": "eco"},
    }, f"the merged shadow state was {doc['state']!r}"
    stamped = doc["metadata"]["desired"]["mode"]["timestamp"]
    assert isinstance(stamped, int) and stamped > 0, f"desired.mode metadata timestamp was {stamped!r}"
    assert "fan" not in doc["metadata"]["desired"], (
        f"the removed key kept metadata: {doc['metadata']['desired']!r}"
    )

    api_doc = json.loads(
        shadow_api.get_thing_shadow(thingName=thing, shadowName=shadow)["payload"].read())
    assert api_doc.get("version") == 3 and api_doc["state"] == doc["state"], (
        f"the signed API read version {api_doc.get('version')!r} state {api_doc['state']!r}, "
        f"the device read version 3 state {doc['state']!r}"
    )
    names = shadow_api.list_named_shadows_for_thing(thingName=thing)["results"]
    assert names == [shadow], f"the thing's named shadows were {names!r}, expected [{shadow!r}]"

    status, deleted = device.call("DELETE")
    assert status == 200, f"the device's shadow delete answered {status}: {deleted!r}"
    status, gone = device.call("GET")
    assert status == 404, f"a read after the delete answered {status}: {gone!r}"
    assert gone.get("message") == f"No shadow exists with name: '{shadow}'", (
        f"the read after the delete returned {gone!r}"
    )
    assert sorted(gone) == ["message", "traceId"], f"the not-found body carried keys {sorted(gone)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
