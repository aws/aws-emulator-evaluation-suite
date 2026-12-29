"""inactive-api-key-ingest-rejected-while-sibling-key-ingests."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inactive-api-key-ingest-rejected-while-sibling-key-ingests"
GROUP = "bearer-token-rotation"
SERVICES = ["logs"]

_POLICY = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Action": ["logs:CallWithBearerToken", "logs:PutLogEvents"],
    "Resource": "*"}]})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _remove_user(iam, user: str) -> None:
    for name in iam.list_user_policies(UserName=user)["PolicyNames"]:
        iam.delete_user_policy(UserName=user, PolicyName=name)
    iam.delete_user(UserName=user)


def _send(ctx, token: str, group: str, stream: str, text: str) -> tuple[int | None, str]:
    """One HLC POST authorised by ``token``; ``(None, reason)`` when no HTTP answer came back."""
    query = urllib.parse.urlencode({"logGroup": group, "logStream": stream})
    url = f"{ctx.client('logs').meta.endpoint_url.rstrip('/')}/services/collector/event?{query}"
    req = urllib.request.Request(
        url, data=json.dumps({"event": text}).encode(), method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, f"no answer: {type(exc).__name__}"


def _send_until(ctx, token, group, stream, text_for, accept, what: str) -> tuple[int, str, str]:
    """Send fresh events until ``accept(status)``; a key's status change reaches ingest after a lag."""
    left = ctx.time_left()
    deadline = time.monotonic() + (150.0 if left is None else max(5.0, min(150.0, left - 90)))
    pause, n = 1.0, 0
    while True:
        n += 1
        text = text_for(n)
        status, body = _send(ctx, token, group, stream, text)
        if status is not None and accept(status):
            return status, body, text
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last answer {status!r}, body {body[:200]!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _stored_until(ctx, logs, group: str, stream: str, text: str) -> list[str]:
    """Read the stream until an event holding ``text`` is stored."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    while True:
        stored = [e["message"] for e in logs.get_log_events(
            logGroupName=group, logStreamName=stream, startFromHead=True)["events"]]
        if any(text in m for m in stored):
            return stored
        if time.monotonic() > deadline:
            raise AssertionError(f"{text!r} was never stored; the stream holds {stored!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Setting one CloudWatch Logs API key Inactive refuses its ingest while the same user's second key
    keeps ingesting into the same stream; reactivating the key restores its ingest.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_HTTP_Endpoints_BearerTokenAuth.html
    """
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    group = ctx.unique_name("sim2real-apikey-rot-lg-")
    stream = "rotation"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    logs.put_bearer_token_authentication(logGroupIdentifier=group,
                                         bearerTokenAuthenticationEnabled=True)

    user = ctx.unique_name("sim2real-apikey-rot-user-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _remove_user(iam, user), "NoSuchEntity"))
    iam.put_user_policy(UserName=user, PolicyName="api-key-ingest", PolicyDocument=_POLICY)

    keys = []
    for _ in range(2):
        cred = iam.create_service_specific_credential(
            UserName=user, ServiceName="logs.amazonaws.com")["ServiceSpecificCredential"]
        ctx.on_cleanup(_teardown(
            lambda c=cred["ServiceSpecificCredentialId"]: iam.delete_service_specific_credential(
                UserName=user, ServiceSpecificCredentialId=c), "NoSuchEntity"))
        secret = cred.get("ServiceCredentialSecret") or ""
        assert len(secret) >= 20, f"an API key secret has {len(secret)} characters"
        keys.append((cred["ServiceSpecificCredentialId"], secret))
    (rotated_id, rotated), (_, sibling) = keys
    assert rotated != sibling, "two credentials of one user returned the same secret"
    tag = ctx.unique_name("r-")

    for label, token in (("rotated", rotated), ("sibling", sibling)):
        _, _, text = _send_until(ctx, token, group, stream, lambda n, lb=label: f"{lb}-active {tag} {n}#",
                                 lambda s: s == 200, f"the {label} key was never accepted")
        _stored_until(ctx, logs, group, stream, text)

    iam.update_service_specific_credential(
        UserName=user, ServiceSpecificCredentialId=rotated_id, Status="Inactive")
    listed = iam.list_service_specific_credentials(UserName=user, ServiceName="logs.amazonaws.com")
    states = {c["ServiceSpecificCredentialId"]: c["Status"]
              for c in listed["ServiceSpecificCredentials"]}
    assert states.get(rotated_id) == "Inactive", f"IAM lists the rotated key as {states.get(rotated_id)!r}"

    status, body, refused = _send_until(
        ctx, rotated, group, stream, lambda n: f"rotated-inactive {tag} {n}#",
        lambda s: s != 200, "the inactive key was never refused")
    assert status == 403, f"the inactive key got status {status!r}: {body[:200]!r}"
    refusal = json.loads(body)
    assert refusal == {"Context": None,
                       "Message": "Authentication failed: Please make sure your API Key is valid."}, (
        f"the inactive key's refusal body was {refusal!r}")
    status, body = _send(ctx, sibling, group, stream, f"sibling-during {tag}#")
    assert status == 200, f"the still-active key was refused with {status!r}: {body[:200]!r}"

    iam.update_service_specific_credential(
        UserName=user, ServiceSpecificCredentialId=rotated_id, Status="Active")
    _, _, restored = _send_until(ctx, rotated, group, stream, lambda n: f"rotated-again {tag} {n}#",
                                 lambda s: s == 200, "the reactivated key was never accepted")
    _stored_until(ctx, logs, group, stream, f"sibling-during {tag}#")
    stored = _stored_until(ctx, logs, group, stream, restored)
    assert not any(refused in m for m in stored), f"the refused event {refused!r} was stored"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
