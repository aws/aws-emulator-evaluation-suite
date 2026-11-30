"""iot-mtls-inactive-certificate-rejected-before-authorization."""

from __future__ import annotations

import http.client
import json
import os
import shutil
import ssl
import tempfile
import time
import urllib.parse

from behavioral_harness import tags

CHECK = "iot-mtls-inactive-certificate-rejected-before-authorization"
GROUP = "policy-authorization"
SERVICES = ["iot"]

_VPCE = "vpce-00000000000000000"
_FOUR = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]
_STATUS_POLL_S = 120.0


def _doc(condition: dict | None) -> str:
    stmt: dict = {"Sid": "DataPlane", "Effect": "Allow", "Action": _FOUR, "Resource": "*"}
    if condition is not None:
        stmt["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [stmt]})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An INACTIVE certificate is refused at the TLS layer, with no HTTP response — a 403 means authz.

    An inactive certificate closes the session with no HTTP response, while an active certificate
    whose policy condition is unsatisfied gets a well-formed HTTP 403 — two different layers.
    """
    iot = ctx.client("iot")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    assert host and "." in host, (
        f"DescribeEndpoint(iot:Data-ATS) returned {host!r}, which is not a reachable host"
    )

    workdir = tempfile.mkdtemp(prefix="sim2real-scn-iot-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))
    topic = f"sim2real/scn/{ctx.unique_name('')}"

    subject = _attach(ctx, iot, workdir, _doc(None))
    # A second, ACTIVE principal whose policy condition cannot be satisfied. It is the reference for
    # what an AUTHORIZATION refusal looks like on this same endpoint at this same moment.
    denied = _attach(ctx, iot, workdir, _doc({"StringEquals": {"aws:SourceVpce": _VPCE}}))

    # 1. Baseline: active certificate, unconditioned policy -> HTTP 200.
    kind, detail = _publish(ctx, host, subject, topic)
    assert (kind, detail) == ("http", 200), (
        f"the ACTIVE certificate with an unconditioned policy got {kind}/{detail!r} publishing to "
        f"{topic!r}; expected an HTTP 200"
    )

    # 2. An authorization refusal on the same endpoint DOES speak HTTP.
    kind, detail = _publish(ctx, host, denied, topic)
    assert (kind, detail) == ("http", 403), (
        f"an active certificate whose policy pins aws:SourceVpce got {kind}/{detail!r}; expected "
        f"an HTTP 403 — this is the reference the assertion below is contrasted against"
    )

    # 3. Break exactly one thing: the certificate's STATUS. Poll to the change rather than sleeping.
    iot.update_certificate(certificateId=subject["id"], newStatus="INACTIVE")
    described = iot.describe_certificate(certificateId=subject["id"])["certificateDescription"]
    assert described["status"] == "INACTIVE", (
        f"UpdateCertificate did not take effect: DescribeCertificate reports "
        f"{described['status']!r}"
    )
    deadline = time.monotonic() + _STATUS_POLL_S
    kind, detail = _publish(ctx, host, subject, topic)
    while (kind, detail) == ("http", 200) and time.monotonic() < deadline:
        time.sleep(2.0)
        kind, detail = _publish(ctx, host, subject, topic)
    assert kind == "transport", (
        f"an INACTIVE certificate produced {kind}/{detail!r} after {_STATUS_POLL_S}s; expected the "
        f"session to be closed with no HTTP response at all. A 403 here would mean the broker "
        f"authenticated the certificate and then authorized it, which is the wrong layer"
    )

    # 4. Repair the one broken thing and require the same publish to succeed again, which proves the
    #    transport failure above was the status and not a broken keypair or an unreachable host.
    iot.update_certificate(certificateId=subject["id"], newStatus="ACTIVE")
    deadline = time.monotonic() + _STATUS_POLL_S
    kind, detail = _publish(ctx, host, subject, topic)
    while (kind, detail) != ("http", 200) and time.monotonic() < deadline:
        time.sleep(2.0)
        kind, detail = _publish(ctx, host, subject, topic)
    assert (kind, detail) == ("http", 200), (
        f"after reactivating the certificate the publish still returns {kind}/{detail!r} after "
        f"{_STATUS_POLL_S}s"
    )


def _publish(ctx, host: str, principal: dict, topic: str) -> tuple[str, object]:
    """Publish over mutual TLS on 8443.

    Returns ``("http", status)`` when the broker answered, or ``("transport", "<ExcName>: ...")``
    when the session died before an HTTP response. The distinction IS the subject of this check, so
    it is returned rather than raised — every other reachability failure (DNS, refused connect)
    lands in the same "transport" bucket, which is why step 4 repairs and re-publishes.
    """
    context = ssl.create_default_context()
    context.load_cert_chain(principal["cert_file"], principal["key_file"])
    conn = None
    try:
        # tls: IoT data-plane publish authenticates with a client certificate (mutual TLS)
        url = ctx.endpoint_url(host, aws_port=8443)
        parsed = urllib.parse.urlsplit(url)
        conn = http.client.HTTPSConnection(
            parsed.hostname, parsed.port or 443, context=context, timeout=30
        )
        conn.request("POST", f"/topics/{topic}?qos=1", body=b'{"p":1}',
                     headers={"content-type": "application/json"})
        resp = conn.getresponse()
        resp.read()
        return "http", resp.status
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        return "transport", f"{type(exc).__name__}: {exc}"
    finally:
        if conn is not None:
            conn.close()


def _attach(ctx, iot, workdir: str, document: str) -> dict:
    """Create a policy + an ACTIVE certificate, attach them, and write the keypair to workdir."""
    policy = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=policy, policyDocument=document)
    ctx.on_cleanup(lambda: _delete_policy(ctx, policy))
    cert = iot.create_keys_and_certificate(setAsActive=True)
    ctx.on_cleanup(lambda cid=cert["certificateId"]: _delete_cert(ctx, cid))
    iot.attach_policy(policyName=policy, target=cert["certificateArn"])
    ctx.on_cleanup(
        lambda a=cert["certificateArn"]: iot.detach_policy(policyName=policy, target=a)
    )
    cert_file = os.path.join(workdir, f"{cert['certificateId'][:12]}.pem")
    key_file = os.path.join(workdir, f"{cert['certificateId'][:12]}.key")
    with open(cert_file, "w", encoding="utf-8") as fh:
        fh.write(cert["certificatePem"])
    with open(key_file, "w", encoding="utf-8") as fh:
        fh.write(cert["keyPair"]["PrivateKey"])
    os.chmod(key_file, 0o600)
    return {"policy": policy, "arn": cert["certificateArn"], "id": cert["certificateId"],
            "cert_file": cert_file, "key_file": key_file}


def _delete_policy(ctx, name: str) -> None:
    """Detach from every target, drop non-default versions, delete. A failure raises."""
    iot = ctx.client("iot")
    try:
        for target in iot.list_targets_for_policy(policyName=name).get("targets") or []:
            iot.detach_policy(policyName=name, target=target)
        for v in iot.list_policy_versions(policyName=name).get("policyVersions") or []:
            if not v.get("isDefaultVersion"):
                iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
        iot.delete_policy(policyName=name)
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(f"could not delete iot policy {name}: {exc}") from exc


def _delete_cert(ctx, cert_id: str) -> None:
    """Deactivate then force-delete the certificate. A failure raises."""
    iot = ctx.client("iot")
    try:
        iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=cert_id, forceDelete=True)
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(f"could not delete iot certificate {cert_id}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
