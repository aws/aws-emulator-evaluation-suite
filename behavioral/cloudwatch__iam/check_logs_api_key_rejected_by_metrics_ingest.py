"""logs-api-key-rejected-by-metrics-ingest."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "logs-api-key-rejected-by-metrics-ingest"
GROUP = "api-keys"
SERVICES = ["cloudwatch", "iam"]

_PAYLOAD = json.dumps({"resourceMetrics": []}).encode()


def _teardown(undo, *not_found: str):
    """Wrap a delete so that only the given not-found codes count as already gone."""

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


def _post_metrics(ctx, key: str) -> tuple[int | None, str]:
    """(status, body) of an empty OTLP metrics export carrying ``key`` as its bearer token."""
    target = ctx.client("cloudwatch").meta.endpoint_url.rstrip("/") + "/v1/metrics"
    req = urllib.request.Request(target, data=_PAYLOAD, method="POST", headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return None, ""


def _accepted(ctx, key: str) -> tuple[int | None, str]:
    """Retry the export until it is accepted, while a new key and its user's policy come live."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(120.0, left - 60.0))
    wait = 1.0
    while True:
        status, body = _post_metrics(ctx, key)
        if status == 200 or time.monotonic() > deadline:
            return status, body
        time.sleep(wait)
        wait = min(wait * 2, 2.0)


def _new_key(iam, ctx, user: str, service: str) -> str:
    cred = iam.create_service_specific_credential(
        UserName=user, ServiceName=service, CredentialAgeDays=1)["ServiceSpecificCredential"]
    cid = cred["ServiceSpecificCredentialId"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_service_specific_credential(
        UserName=user, ServiceSpecificCredentialId=cid), "NoSuchEntity"))
    assert re.fullmatch(r"\w{20,128}", cid), f"the {service} key's id has an unexpected shape"
    secret = cred.get("ServiceCredentialSecret")
    assert cred["ServiceName"] == service and isinstance(secret, str) and secret, (
        f"the {service} key came back as {cred['ServiceName']!r} with a secret present: {bool(secret)}")
    return secret


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An API key issued for CloudWatch Logs is refused by OTLP metrics ingest as an invalid key,
    while the same user's CloudWatch key is accepted: each key is bound to its own service.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-OTLP-MetricsBearerTokenAuth.html
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-xsvc-cwscope-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    iam.put_user_policy(
        UserName=user, PolicyName="both-ingest-paths",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Resource": "*",
            "Action": ["cloudwatch:CallWithBearerToken", "cloudwatch:PutMetricData",
                       "logs:CallWithBearerToken", "logs:PutLogEvents"]}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="both-ingest-paths"), "NoSuchEntity"))

    metrics_key = _new_key(iam, ctx, user, "cloudwatch.amazonaws.com")
    logs_key = _new_key(iam, ctx, user, "logs.amazonaws.com")

    status, body = _accepted(ctx, metrics_key)
    assert status == 200, f"the CloudWatch key was not accepted by metrics ingest: {status!r} {body[:200]!r}"

    for _ in range(5):  # no answer at all is a connection fault, not the refusal
        status, body = _post_metrics(ctx, logs_key)
        if status is not None:
            break
        time.sleep(2)
    assert status == 403, f"metrics ingest answered the Logs key with {status!r} {body[:200]!r}"
    refusal = json.loads(body)
    assert refusal == {"code": 7, "message": "Authentication failed: invalid API key."}, (
        f"the Logs key was refused with {refusal!r}")

    status, body = _accepted(ctx, metrics_key)
    assert status == 200, f"after the refusal the CloudWatch key answered {status!r} {body[:200]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
