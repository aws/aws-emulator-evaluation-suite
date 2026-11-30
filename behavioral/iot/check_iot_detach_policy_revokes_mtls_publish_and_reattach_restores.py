"""iot-detach-policy-revokes-mtls-publish-and-reattach-restores."""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import ssl
import tempfile
import time
import urllib.parse

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "iot-detach-policy-revokes-mtls-publish-and-reattach-restores"
GROUP = "policy-attachment"
SERVICES = ["iot"]

_FOUR = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]
_DOC = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Sid": "DataPlane", "Effect": "Allow", "Action": _FOUR, "Resource": "*"}],
})
#: Measured against real AWS: revocation was observable in 2.1s and restoration in 0.1s. The budget
#: is generous because it is a propagation window, not a documented bound.
_PROPAGATION_POLL_S = 180.0
#: Measured against real AWS: a 403 from the broker carries no error text, only this shape, with a
#: fresh request id in "traceId" each time.
_TRACE_ID_RE = re.compile(r"^[0-9a-f-]{8,36}$")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """DetachPolicy revokes an in-flight mTLS publish, and AttachPolicy restores it — both observed
    at the data plane, not only in ListAttachedPolicies, so a bookkeeping-only detach cannot pass.
    """
    iot = ctx.client("iot")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    assert host and "." in host, (
        f"DescribeEndpoint(iot:Data-ATS) returned {host!r}, which is not a reachable host"
    )

    workdir = tempfile.mkdtemp(prefix="sim2real-scn-iot-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))
    topic = f"sim2real/scn/{ctx.unique_name('')}"

    policy = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=policy, policyDocument=_DOC)
    ctx.on_cleanup(lambda: _delete_policy(ctx, policy))

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_arn, cert_id = cert["certificateArn"], cert["certificateId"]
    ctx.on_cleanup(lambda: _delete_cert(ctx, cert_id))
    cert_file = os.path.join(workdir, "device.pem")
    key_file = os.path.join(workdir, "device.key")
    with open(cert_file, "w", encoding="utf-8") as fh:
        fh.write(cert["certificatePem"])
    with open(key_file, "w", encoding="utf-8") as fh:
        fh.write(cert["keyPair"]["PrivateKey"])
    os.chmod(key_file, 0o600)

    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(lambda: _detach_quietly(ctx, policy, cert_arn))

    # 1. The control: the edge works before anything is broken.
    status, body = _publish(ctx, host, cert_file, key_file, topic)
    assert status == 200, (
        f"the attached policy should permit the publish, but {topic!r} returned HTTP {status} "
        f"({body!r}) — with this failing, the revocation below cannot be attributed to the detach"
    )
    attached = [p["policyName"] for p in iot.list_attached_policies(target=cert_arn)["policies"]]
    assert attached == [policy], (
        f"ListAttachedPolicies returned {attached!r}, expected [{policy!r}]"
    )

    # 2. Break exactly one thing: the attachment. Poll to the observable rather than sleeping.
    iot.detach_policy(policyName=policy, target=cert_arn)
    after = [p["policyName"] for p in iot.list_attached_policies(target=cert_arn)["policies"]]
    assert after == [], (
        f"after DetachPolicy the certificate still reports attached policies {after!r}"
    )
    revoked_at, status, body = _poll_status(ctx, host, cert_file, key_file, topic, want=403)
    assert status == 403, (
        f"after detaching the only policy the publish still returns HTTP {status} ({body!r}) after "
        f"{_PROPAGATION_POLL_S}s — the detach did not reach the authorizer"
    )
    payload = json.loads(body)
    assert payload.get("message") is None, (
        f"after detaching the only policy the 403 body carried a message: {payload!r}; expected "
        f"the broker's unauthorized-publish body, which names no reason — {{'message': None, "
        f"'traceId': <id>}}"
    )
    assert _TRACE_ID_RE.match(payload.get("traceId") or ""), (
        f"the 403 body's traceId {payload.get('traceId')!r} is not the request-id shape the "
        f"broker fills it with"
    )

    # 3. Repair the one broken thing: re-attach, and require the SAME topic to receive again. That
    #    is what proves step 2 measured the detach rather than a topic that stopped working.
    iot.attach_policy(policyName=policy, target=cert_arn)
    restored_at, status, body = _poll_status(ctx, host, cert_file, key_file, topic, want=200)
    assert status == 200, (
        f"after re-attaching the policy the publish still returns HTTP {status} ({body!r}) after "
        f"{_PROPAGATION_POLL_S}s; revocation had been observed {revoked_at:.1f}s after the detach"
    )
    print(f"[timing] revoked after {revoked_at:.1f}s, restored after {restored_at:.1f}s")


def _poll_status(ctx, host: str, cert_file: str, key_file: str, topic: str,
                 *, want: int) -> tuple[float, int, bytes]:
    """Publish until the status is `want` or the budget runs out. Returns (elapsed, status, body)."""
    started = time.monotonic()
    deadline = started + _PROPAGATION_POLL_S
    status, body = _publish(ctx, host, cert_file, key_file, topic)
    while status != want and time.monotonic() < deadline:
        time.sleep(2.0)
        status, body = _publish(ctx, host, cert_file, key_file, topic)
    return time.monotonic() - started, status, body


def _publish(ctx, host: str, cert_file: str, key_file: str, topic: str) -> tuple[int, bytes]:
    """POST /topics/<topic> over mutual TLS on 8443. Returns (status, body).

    A transport failure is an AssertionError naming the host: an unreachable data plane is the
    fidelity gap this check measures, and a Skip would hide it.
    """
    context = ssl.create_default_context()
    context.load_cert_chain(cert_file, key_file)
    conn = None
    try:
        # tls: IoT data-plane publish authenticates with a client certificate (mutual TLS)
        url = ctx.endpoint_url(host, aws_port=8443)
        parsed = urllib.parse.urlsplit(url)
        conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, context=context, timeout=30)
        conn.request("POST", f"/topics/{topic}?qos=1", body=b'{"p":1}',
                     headers={"content-type": "application/json"})
        resp = conn.getresponse()
        return resp.status, resp.read()[:400]
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise AssertionError(
            f"the IoT data plane at {host}:8443 could not be reached over mutual TLS: "
            f"{type(exc).__name__}: {exc}"
        ) from exc
    finally:
        if conn is not None:
            conn.close()


def _detach_quietly(ctx, policy: str, target: str) -> None:
    """Detach if still attached. A failed detach raises; only a vanished target is swallowed."""
    iot = ctx.client("iot")
    try:
        names = [p["policyName"] for p in iot.list_attached_policies(target=target)["policies"]]
        if policy in names:
            iot.detach_policy(policyName=policy, target=target)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_policy(ctx, name: str) -> None:
    """Detach from every target, drop non-default versions, delete. A failed delete raises."""
    iot = ctx.client("iot")
    try:
        for target in iot.list_targets_for_policy(policyName=name).get("targets") or []:
            iot.detach_policy(policyName=name, target=target)
        for v in iot.list_policy_versions(policyName=name).get("policyVersions") or []:
            if not v.get("isDefaultVersion"):
                iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
        iot.delete_policy(policyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_cert(ctx, cert_id: str) -> None:
    """Deactivate then force-delete the certificate. A failed delete raises."""
    iot = ctx.client("iot")
    try:
        iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=cert_id, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
