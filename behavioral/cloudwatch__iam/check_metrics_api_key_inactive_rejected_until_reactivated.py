"""metrics-api-key-inactive-rejected-until-reactivated."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metrics-api-key-inactive-rejected-until-reactivated"
GROUP = "api-keys"
SERVICES = ["cloudwatch", "iam"]

_SERVICE = "cloudwatch.amazonaws.com"
_BODY = json.dumps({"resourceMetrics": []}).encode()


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; a failure other than the not-found codes raises."""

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


def _ingest(ctx, bearer: str) -> tuple[int | None, str]:
    """Send one empty OTLP metrics request authorized by ``bearer``."""
    base = ctx.client("cloudwatch").meta.endpoint_url.rstrip("/")
    req = urllib.request.Request(
        f"{base}/v1/metrics", data=_BODY, method="POST",
        headers={"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return None, ""


def _wait_for(ctx, bearer: str, want: int) -> tuple[int | None, str]:
    """Repeat the request until it answers ``want``: a status change reaches the endpoint late."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(150.0, left - 60.0))
    pause = 1.0
    while True:
        status, body = _ingest(ctx, bearer)
        if status == want:
            return status, body
        if time.monotonic() > deadline:
            raise AssertionError(f"ingest never answered {want}; the last answer was {status!r} {body[:200]!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Marking a CloudWatch API key Inactive makes OTLP ingest refuse it as an invalid key, and
    setting it Active again restores ingest with the same secret.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-OTLP-MetricsBearerTokenAuth.html
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cwinactive-")
    iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=name), "NoSuchEntity"))
    iam.put_user_policy(
        UserName=name, PolicyName="bearer-ingest",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Resource": "*",
            "Action": ["cloudwatch:PutMetricData", "cloudwatch:CallWithBearerToken"]}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=name, PolicyName="bearer-ingest"), "NoSuchEntity"))

    made = iam.create_service_specific_credential(
        UserName=name, ServiceName=_SERVICE, CredentialAgeDays=1)["ServiceSpecificCredential"]
    key_id = made["ServiceSpecificCredentialId"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_service_specific_credential(
        UserName=name, ServiceSpecificCredentialId=key_id), "NoSuchEntity"))
    assert re.fullmatch(r"\w{20,128}", key_id), "the created API key's id has an unexpected shape"
    assert (made["ServiceName"], made["Status"]) == (_SERVICE, "Active"), (
        f"the created API key reads service/status {(made['ServiceName'], made['Status'])!r}")
    secret = made.get("ServiceCredentialSecret")
    assert isinstance(secret, str) and secret, "the created API key carries no ServiceCredentialSecret"

    status, body = _wait_for(ctx, secret, 200)
    assert status == 200, f"the Active key was refused: {status!r} {body[:200]!r}"

    iam.update_service_specific_credential(
        UserName=name, ServiceSpecificCredentialId=key_id, Status="Inactive")
    status, body = _wait_for(ctx, secret, 403)
    refusal = json.loads(body)
    assert refusal == {"code": 7, "message": "Authentication failed: invalid API key."}, (
        f"the Inactive key was refused with {refusal!r}")
    deadline = time.monotonic() + 60.0
    while True:  # the listing may show the status change late
        listed = iam.list_service_specific_credentials(UserName=name, ServiceName=_SERVICE)[
            "ServiceSpecificCredentials"]
        states = [c["Status"] for c in listed if c["ServiceSpecificCredentialId"] == key_id]
        if states == ["Inactive"] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert states == ["Inactive"], f"the listing shows the key as {states!r}, expected ['Inactive']"

    iam.update_service_specific_credential(
        UserName=name, ServiceSpecificCredentialId=key_id, Status="Active")
    status, body = _wait_for(ctx, secret, 200)
    assert status == 200, f"the re-activated key was refused: {status!r} {body[:200]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
