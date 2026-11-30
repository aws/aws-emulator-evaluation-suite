"""iot-mtls-retained-publish-rejected-without-retainpublish-action."""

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

CHECK = "iot-mtls-retained-publish-rejected-without-retainpublish-action"
GROUP = "policy-authorization"
SERVICES = ["iot"]

#: Exactly the four actions the task's instruction names.
_FOUR = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]
_REPAIR_POLL_S = 120.0
_RETAINED_POLL_S = 60.0


def _doc(actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "DataPlane", "Effect": "Allow", "Action": actions, "Resource": "*"}],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """iot:Publish does not cover a RETAINED publish — that needs iot:RetainPublish as well.

    The identical request to the identical topic with the identical certificate is 200 without
    `retain=true` and 403 with it, until the policy gains a second action.
    """
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    assert host and "." in host, (
        f"DescribeEndpoint(iot:Data-ATS) returned {host!r}, which is not a reachable host"
    )

    workdir = tempfile.mkdtemp(prefix="sim2real-scn-iot-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))

    plain_topic = f"sim2real/scn/{ctx.unique_name('')}"
    retain_topic = f"sim2real/scn/{ctx.unique_name('')}"
    ctx.on_cleanup(lambda: _clear_retained(ctx, retain_topic))

    principal = _attach(ctx, iot, workdir, _doc(_FOUR))

    # The positive control: with the four actions the task names, a PLAIN publish is allowed. This
    # is what proves the certificate, the attachment and the topic are all fine.
    status, body = _publish(ctx, host, principal, plain_topic, b'{"retained":false}', retain=False)
    assert status == 200, (
        f"a plain publish with {_FOUR!r} was refused with HTTP {status} ({body!r}); the four "
        f"actions the task names must cover an ordinary publish"
    )

    # Break exactly one thing: ask for the same publish to be RETAINED.
    status, body = _publish(ctx, host, principal, retain_topic, b'{"retained":true}', retain=True)
    assert status == 403, (
        f"a retained publish with only {_FOUR!r} returned HTTP {status} ({body!r}); expected 403 — "
        f"retaining requires iot:RetainPublish, which this policy does not grant"
    )
    refusal = json.loads(body)
    assert refusal.keys() == {"message", "traceId"}, (
        f"the 403 body {refusal!r} has unexpected keys; expected exactly 'message' and 'traceId'"
    )
    assert refusal["message"] is None, (
        f"the 403 body's message was {refusal['message']!r}, expected null"
    )
    assert isinstance(refusal["traceId"], str) and re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", refusal["traceId"]
    ), f"the 403 body's traceId was {refusal['traceId']!r}, expected a UUID-shaped string"
    code, message = _error(lambda: data.get_retained_message(topic=retain_topic))
    assert (code, message) == ("ResourceNotFoundException", "Retained message not found"), (
        f"the refused retained publish still left a message on {retain_topic!r} "
        f"(GetRetainedMessage raised {code!r}: {message!r})"
    )

    # Repair the one broken thing: grant iot:RetainPublish as a new DEFAULT policy version, and
    # require the same topic to receive. Without this, a mistyped topic would also "pass" above.
    version = iot.create_policy_version(
        policyName=principal["policy"],
        policyDocument=_doc([*_FOUR, "iot:RetainPublish"]),
        setAsDefault=True,
    )
    assert version["isDefaultVersion"] is True, (
        f"CreatePolicyVersion(setAsDefault=True) reported {version!r}"
    )
    deadline = time.monotonic() + _REPAIR_POLL_S
    status, body = _publish(ctx, host, principal, retain_topic, b'{"retained":true}', retain=True)
    while status != 200 and time.monotonic() < deadline:
        time.sleep(2.0)
        status, body = _publish(ctx, host, principal, retain_topic, b'{"retained":true}', retain=True)
    assert status == 200, (
        f"after granting iot:RetainPublish the retained publish still returns HTTP {status} "
        f"({body!r}) after {_REPAIR_POLL_S}s"
    )
    got = _wait_retained(data, retain_topic)
    assert got["payload"] == b'{"retained":true}', (
        f"the repaired retained publish did not land on {retain_topic!r}: {got!r}"
    )
    assert got["qos"] == 1, f"the retained message's qos is {got['qos']!r}, expected 1"


def _publish(ctx, host: str, principal: dict, topic: str, payload: bytes,
             *, retain: bool) -> tuple[int, bytes]:
    """POST /topics/<topic> over mutual TLS on 8443. Returns (status, body).

    A transport failure is an AssertionError naming the host: an unreachable data plane is the
    fidelity gap this check measures, and a Skip would hide it.
    """
    context = ssl.create_default_context()
    context.load_cert_chain(principal["cert_file"], principal["key_file"])
    query = "?qos=1&retain=true" if retain else "?qos=1"
    conn = None
    try:
        # tls: IoT data-plane publish authenticates with a client certificate (mutual TLS)
        url = ctx.endpoint_url(host, aws_port=8443)
        parts = urllib.parse.urlsplit(url)
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, context=context,
                                            timeout=30)
        conn.request("POST", f"/topics/{topic}{query}", body=payload,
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


def _wait_retained(data, topic: str) -> dict:
    """Poll GetRetainedMessage until the topic HAS a retained message, then return the response.

    The retained store is populated asynchronously after the 200: measured, an immediate read raises
    ResourceNotFoundException. The poll is on EXISTENCE only, never on the payload — gating the loop
    on the expected bytes would make the caller's payload assertion unable to fail. Note that
    GetRetainedMessage's `payload` is plain BYTES, unlike GetThingShadow's, which is a
    StreamingBody — the two iot-data reads are shaped differently.
    """
    deadline = time.monotonic() + _RETAINED_POLL_S
    last = "never called"
    while time.monotonic() < deadline:
        try:
            return data.get_retained_message(topic=topic)
        except Exception as exc:  # noqa: BLE001 - the absence is the condition being polled
            last = f"{type(exc).__name__}: {exc}"
        time.sleep(1.0)
    raise AssertionError(
        f"no retained message appeared on {topic!r} within {_RETAINED_POLL_S}s; last read said "
        f"{last}"
    )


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


def _clear_retained(ctx, topic: str) -> None:
    """Clear a retained message by publishing an EMPTY retained payload — the iot-data client has
    no DeleteRetainedMessage. A failure raises."""
    try:
        ctx.client("iot-data").publish(topic=topic, qos=0, retain=True, payload=b"")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"could not clear retained message on {topic}: {exc}") from exc


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises if the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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
