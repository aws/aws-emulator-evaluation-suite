"""iot-mtls-publish-refused-when-policy-pins-sourcevpce-rejected."""

from __future__ import annotations

import http.client
import urllib.parse
import json
import os
import shutil
import ssl
import tempfile
import time

from behavioral_harness import tags

CHECK = "iot-mtls-publish-refused-when-policy-pins-sourcevpce-rejected"
GROUP = "policy-authorization"
SERVICES = ["iot"]

_VPCE = "vpce-00000000000000000"
# The task's four data-plane actions, plus iot:RetainPublish. The extra action is not decoration:
# on AWS, a retained publish with only the four is 403 whatever the Condition
# says, and a retained message is the only observable this check has for "the publish did not
# happen". iot:RetainPublish is on BOTH policies, so it is not the thing under test.
_ACTIONS = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive", "iot:RetainPublish"]
_REPAIR_POLL_S = 120.0
_RETAINED_POLL_S = 60.0


def _doc(condition: dict | None) -> str:
    stmt: dict = {"Sid": "DataPlane", "Effect": "Allow", "Action": _ACTIONS, "Resource": "*"}
    if condition is not None:
        stmt["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [stmt]})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An mTLS publish under a policy pinned to aws:SourceVpce is refused with 403 from outside the
    endpoint and retains nothing, while an unpinned principal publishes; once the pin is removed the
    same publish succeeds."""
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    assert host and "." in host, (
        f"DescribeEndpoint(iot:Data-ATS) returned {host!r}, which is not a host the data plane can "
        f"be reached on"
    )

    workdir = tempfile.mkdtemp(prefix="sim2real-scn-iot-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))

    pinned_topic = f"sim2real/scn/{ctx.unique_name('')}"
    control_topic = f"sim2real/scn/{ctx.unique_name('')}"
    second_topic = f"sim2real/scn/{ctx.unique_name('')}"
    for topic in (pinned_topic, control_topic, second_topic):
        ctx.on_cleanup(lambda t=topic: _clear_retained(ctx, t))

    # Both sides exist before anything is published, so no propagation delta separates them.
    pinned = _attach(ctx, iot, workdir, _doc({"StringEquals": {"aws:SourceVpce": _VPCE}}))
    control = _attach(ctx, iot, workdir, _doc(None))

    # 1. The barrier: the control side delivers. This proves the endpoint, the mTLS handshake, the
    #    certificate attachment and the retained-message store all work in this account, right now.
    status, body = _publish(ctx, host, control, control_topic, b'{"side":"control"}')
    assert status == 200, (
        f"the CONTROL principal (same document, no Condition) was refused with HTTP {status} "
        f"({body!r}) publishing to {control_topic!r} on {host}:8443 — with the control failing, "
        f"nothing below can be attributed to the condition"
    )
    got = _wait_retained(data, control_topic)
    assert got["payload"] == b'{"side":"control"}', (
        f"the control's retained message on {control_topic!r} did not round-trip its payload: "
        f"{got!r}"
    )

    # 2. The claim: the same act by the pinned principal is refused.
    status, body = _publish(ctx, host, pinned, pinned_topic, b'{"side":"pinned"}')
    assert status == 403, (
        f"the principal whose policy pins aws:SourceVpce to {_VPCE!r} published from the public "
        f"internet and got HTTP {status} ({body!r}); expected 403 — the condition is not enforced"
    )

    # 3. A FURTHER control delivery after the refusal. One arrival can be luck; a sustained control
    #    while the pinned side stays empty cannot.
    status, body = _publish(ctx, host, control, second_topic, b'{"side":"control-2"}')
    assert status == 200, (
        f"the control's second publish to {second_topic!r} got HTTP {status} ({body!r}); the "
        f"control must stay live for the absence below to mean anything"
    )
    got = _wait_retained(data, second_topic)
    assert got["payload"] == b'{"side":"control-2"}', (
        f"the control's second retained message did not round-trip: {got!r}"
    )

    # 4. The effect is absent: the refused publish left nothing in the retained store.
    code, message = _error(lambda: data.get_retained_message(topic=pinned_topic))
    assert (code, message) == ("ResourceNotFoundException", "Retained message not found"), (
        f"the refused publish still left a retained message on {pinned_topic!r} "
        f"(GetRetainedMessage raised {code!r}: {message!r}) — a 403 that still delivers is worse "
        f"than no restriction at all"
    )
    retained = {r["topic"] for r in _list_retained(data)}
    assert pinned_topic not in retained, (
        f"{pinned_topic!r} appears in ListRetainedMessages {sorted(retained)!r} despite the 403"
    )
    assert {control_topic, second_topic} <= retained, (
        f"the control's two topics are missing from ListRetainedMessages {sorted(retained)!r}, so "
        f"the absence of {pinned_topic!r} proves nothing"
    )

    # 5. Repair exactly the one broken thing — swap the pinned policy for the unconditioned one on
    #    the SAME certificate — and require the SAME topic to receive. This is what makes the
    #    absence above a check rather than a coincidence.
    iot.detach_policy(policyName=pinned["policy"], target=pinned["arn"])
    iot.attach_policy(policyName=control["policy"], target=pinned["arn"])
    ctx.on_cleanup(
        lambda: iot.detach_policy(policyName=control["policy"], target=pinned["arn"])
    )
    deadline = time.monotonic() + _REPAIR_POLL_S
    status, body = _publish(ctx, host, pinned, pinned_topic, b'{"side":"repaired"}')
    while status != 200 and time.monotonic() < deadline:
        time.sleep(2.0)
        status, body = _publish(ctx, host, pinned, pinned_topic, b'{"side":"repaired"}')
    assert status == 200, (
        f"after replacing the VPCE-pinned policy with the unconditioned one on the same "
        f"certificate, publishing to {pinned_topic!r} still returns HTTP {status} ({body!r}) after "
        f"{_REPAIR_POLL_S}s — the topic was never reachable, so step 4 measured the wrong thing"
    )
    got = _wait_retained(data, pinned_topic)
    assert got["payload"] == b'{"side":"repaired"}', (
        f"the repaired publish did not land on {pinned_topic!r}: {got!r}"
    )


def _publish(ctx, host: str, principal: dict, topic: str, payload: bytes) -> tuple[int, bytes]:
    """POST /topics/<topic>?retain=true over mutual TLS on 8443. Returns (status, body).

    A transport failure is an AssertionError naming the host: the data plane being unreachable is
    the fidelity gap this check exists to measure, and reporting it as a Skip would hide it.
    """
    context = ssl.create_default_context()
    context.load_cert_chain(principal["cert_file"], principal["key_file"])
    conn = None
    try:
        # tls: IoT data-plane publish authenticates with a client certificate (mutual TLS)
        _url = ctx.endpoint_url(host, aws_port=8443)
        _t = urllib.parse.urlsplit(_url)
        conn = http.client.HTTPSConnection(_t.hostname, _t.port or 443, context=context, timeout=30)
        conn.request("POST", f"/topics/{topic}?qos=1&retain=true", body=payload,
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


def _wait_retained(data, topic: str) -> dict:
    """Poll GetRetainedMessage until the topic HAS a retained message, then return the response.

    The retained store is populated asynchronously after the 200: an immediate read raises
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


def _list_retained(data) -> list[dict]:
    """Every retained topic, paginated — the account is shared, so page one is not the answer."""
    out: list[dict] = []
    token = None
    while True:
        kwargs = {"nextToken": token} if token else {}
        resp = data.list_retained_messages(**kwargs)
        out.extend(resp.get("retainedTopics") or [])
        token = resp.get("nextToken")
        if not token:
            return out


def _clear_retained(ctx, topic: str) -> None:
    """A retained message is cleared by publishing an EMPTY retained payload — there is no
    DeleteRetainedMessage on the iot-data client. A failure raises."""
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
