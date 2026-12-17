"""discover-without-greengrass-discover-permission-forbidden."""
from __future__ import annotations

import json
import os
import socket
import tempfile
import time
import urllib.parse

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "discover-without-greengrass-discover-permission-forbidden"
GROUP = "greengrass-discovery"
SERVICES = ["greengrassv2", "iot"]

_NOT_FOUND = "The thing provided for discovery was not found"
_REACH_BUDGET_S = 600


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


def _drop_policy(iot, name: str) -> None:
    """Deletes every non-default version, then the policy itself."""
    for version in iot.list_policy_versions(policyName=name)["policyVersions"]:
        if not version["isDefaultVersion"]:
            iot.delete_policy_version(policyName=name, policyVersionId=version["versionId"])
    iot.delete_policy(policyName=name)


def _retire_certificate(iot, cert_id: str) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id)


def _policy(*statements: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def _until_reachable(ctx, base: str) -> None:
    """Wait until the data endpoint accepts a connection: an account's endpoint is published by its
    first DescribeEndpoint, and its DNS name can take minutes to resolve and to reach."""
    parts = urllib.parse.urlsplit(base)
    left = ctx.time_left()
    budget = _REACH_BUDGET_S if left is None else min(_REACH_BUDGET_S, left - 120)
    deadline = time.monotonic() + budget
    while True:
        try:
            socket.create_connection((parts.hostname, parts.port or 443), timeout=5).close()
            return
        except OSError as exc:
            if time.monotonic() > deadline:
                raise AssertionError(f"{parts.hostname} not reachable within {budget:.0f}s: {exc}")
        time.sleep(2)


class _Device:
    """A client device asking the discovery endpoint over TLS with its own X.509 certificate."""

    def __init__(self, ctx, base: str, cert_path: str, key_path: str) -> None:
        self._ctx = ctx
        self._cert = (cert_path, key_path)
        self._base = base

    def discover(self, thing: str) -> tuple[int, str, dict]:
        """(status, x-amzn-ErrorType, JSON body); retries only while the new certificate's TLS is refused."""
        url = f"{self._base}/greengrass/discover/thing/{thing}"
        pause = 1.0
        for _ in range(7):
            try:
                return self._get(url)
            except requests.exceptions.ConnectionError:
                time.sleep(pause)
                pause = min(pause * 2, 8.0)
        return self._get(url)

    def _get(self, url: str) -> tuple[int, str, dict]:
        resp = requests.get(url, cert=self._cert, verify=self._ctx.http_verify, timeout=20)
        return resp.status_code, resp.headers.get("x-amzn-ErrorType", ""), resp.json()

    def await_status(self, thing: str, status: int) -> tuple[int, str, dict]:
        """Polls until the answer for ``thing`` has ``status``, while an IoT policy change takes effect."""
        pause = 1.0
        for _ in range(12):
            got = self.discover(thing)
            if got[0] == status:
                return got
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
        raise AssertionError(f"discovery for the device never answered {status}; last answer {got!r}")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Greengrass discovery forbids a device whose IoT policy lacks greengrass:Discover, answers
    for its own thing once the permission is added, and forbids it again once it is withdrawn.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/greengrass-discover-api.html
    """
    iot = ctx.client("iot")

    device = ctx.unique_name("sim2real-xsvc-ggdev-")
    neighbour = ctx.unique_name("sim2real-xsvc-ggnbr-")
    policy = ctx.unique_name("sim2real-xsvc-ggpol-")

    device_arn = iot.create_thing(thingName=device)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=device), "ResourceNotFoundException"))
    iot.create_thing(thingName=neighbour)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=neighbour), "ResourceNotFoundException"))

    connect_only = {"Effect": "Allow", "Action": "iot:Connect", "Resource": "*"}
    iot.create_policy(policyName=policy, policyDocument=_policy(connect_only),
                      tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_policy(iot, policy), "ResourceNotFoundException"))

    keys = iot.create_keys_and_certificate(setAsActive=True)
    cert_arn, cert_id = keys["certificateArn"], keys["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, cert_id), "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(_teardown(lambda: iot.detach_policy(policyName=policy, target=cert_arn),
                             "ResourceNotFoundException"))
    iot.attach_thing_principal(thingName=device, principal=cert_arn)
    ctx.on_cleanup(_teardown(lambda: iot.detach_thing_principal(thingName=device, principal=cert_arn),
                             "ResourceNotFoundException"))

    with tempfile.TemporaryDirectory() as workdir:
        cert_path = os.path.join(workdir, "device.cert.pem")
        key_path = os.path.join(workdir, "device.private.key")
        with open(cert_path, "w") as fh:
            fh.write(keys["certificatePem"])
        with open(key_path, "w") as fh:
            fh.write(keys["keyPair"]["PrivateKey"])
        # Discovery is also served on the account's IoT data endpoint, port 8443.
        base = ctx.endpoint_url(
            iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"], aws_port=8443
        )
        _until_reachable(ctx, base)
        client = _Device(ctx, base, cert_path, key_path)

        status, kind, body = client.discover(device)
        assert (status, kind) == (403, "ForbiddenException:"), (
            f"discovery without greengrass:Discover answered {(status, kind)!r}"
        )
        assert set(body) == {"message", "traceId"} and body["message"] is None, (
            f"the forbidden answer's body has keys {sorted(body)!r} and message {body.get('message')!r}"
        )

        discover_own = {"Effect": "Allow", "Action": "greengrass:Discover", "Resource": device_arn}
        granted = iot.create_policy_version(
            policyName=policy, policyDocument=_policy(connect_only, discover_own), setAsDefault=True
        )["policyVersionId"]
        assert iot.get_policy(policyName=policy)["defaultVersionId"] == granted, (
            "the policy version granting greengrass:Discover is not the default version"
        )

        # With the permission the request passes authorization; an unassociated device has no cores.
        allowed = client.await_status(device, 404)
        assert allowed == (404, "ResourceNotFoundException:", {"errorMessage": _NOT_FOUND}), (
            f"discovery with greengrass:Discover answered {allowed!r}"
        )
        status, kind, body = client.discover(neighbour)
        assert (status, kind, body.get("message", "absent")) == (403, "ForbiddenException:", None), (
            f"discovery for a thing outside the policy's resource answered {(status, kind, body)!r}"
        )

        iot.set_default_policy_version(policyName=policy, policyVersionId="1")
        status, kind, body = client.await_status(device, 403)
        assert (kind, body.get("message", "absent")) == ("ForbiddenException:", None), (
            f"discovery after the permission was withdrawn answered {(status, kind, body)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
