"""iot-sigv4-publish-unaffected-by-certificate-policy-condition."""

from __future__ import annotations

import http.client
import json
import os
import shutil
import ssl
import tempfile
import urllib.parse

from behavioral_harness import tags

CHECK = "iot-sigv4-publish-unaffected-by-certificate-policy-condition"
GROUP = "policy-authorization"
SERVICES = ["iot"]

_VPCE = "vpce-00000000000000000"
_ACTIONS = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]
_DOC = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "AllowDataPlaneViaVPCE", "Effect": "Allow", "Action": _ACTIONS, "Resource": "*",
        "Condition": {"StringEquals": {"aws:SourceVpce": _VPCE}},
    }],
})


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An IoT policy scopes the CERTIFICATE principal only — a SigV4 caller reaches the same topic.

    The same topic is 403 over mTLS for a certificate whose policy pins aws:SourceVpce, and 200 for
    the account's IAM principal over SigV4: an IoT policy is never consulted for SigV4 requests.
    """
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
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
    ctx.on_cleanup(lambda: iot.detach_policy(policyName=policy, target=cert_arn))

    # The certificate principal is refused: the condition is in force.
    status, body = _publish_mtls(ctx, host, cert_file, key_file, topic)
    assert status == 403, (
        f"the certificate whose policy pins aws:SourceVpce published to {topic!r} and got HTTP "
        f"{status} ({body!r}); expected 403, otherwise the contrast below is meaningless"
    )
    parsed_body = json.loads(body)
    assert set(parsed_body) == {"message", "traceId"} and parsed_body["message"] is None, (
        f"the refused certificate publish to {topic!r} returned body {parsed_body!r}; expected "
        f"the IoT data plane's standard 403 body: a null message plus a traceId"
    )

    # The SAME topic, over SigV4, with the leased IAM principal: allowed. The IoT policy is not
    # consulted, so the restriction the task asked for does not extend to this caller.
    resp = data.publish(topic=topic, qos=1, payload=b'{"via":"sigv4"}')
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the SigV4 publish to {topic!r} returned "
        f"{resp['ResponseMetadata']['HTTPStatusCode']!r}; an IoT policy attached to a certificate "
        f"must not restrict an IAM principal"
    )

    # And the IoT policy really is the one that refused the certificate: the effective policy for
    # that principal is the conditioned document, not something else or nothing.
    eff = iot.get_effective_policies(principal=cert_arn)["effectivePolicies"]
    assert len(eff) == 1, (
        f"expected exactly one effective policy on the certificate, got "
        f"{[p.get('policyName') for p in eff]!r}"
    )
    assert json.loads(eff[0]["policyDocument"]) == json.loads(_DOC), (
        f"the certificate's effective document is {eff[0]['policyDocument']!r}"
    )


def _publish_mtls(ctx, host: str, cert_file: str, key_file: str, topic: str) -> tuple[int, bytes]:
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
        parts = urllib.parse.urlsplit(url)
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, context=context, timeout=30)
        conn.request("POST", f"/topics/{topic}?qos=1", body=b'{"via":"mtls"}',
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
