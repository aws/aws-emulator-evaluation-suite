"""metrics-api-key-secret-shown-once-and-reset-retires-it."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metrics-api-key-secret-shown-once-and-reset-retires-it"
GROUP = "api-keys"
SERVICES = ["cloudwatch", "iam"]

_SERVICE = "cloudwatch.amazonaws.com"
_EMPTY_EXPORT = json.dumps({"resourceMetrics": []}).encode()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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


def _export(ctx, token: str) -> tuple[int | None, str]:
    """POST an empty OTLP metrics export with ``token`` as the bearer; (status, body)."""
    url = ctx.client("cloudwatch").meta.endpoint_url.rstrip("/") + "/v1/metrics"
    req = urllib.request.Request(
        url, data=_EMPTY_EXPORT, method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return None, ""


def _export_until(ctx, token: str, done, budget_s: float = 120.0) -> tuple[int | None, str]:
    """Export until ``done(status)`` holds; a new key and its user's policy take time to apply."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(budget_s, left - 60.0))
    delay = 1.0
    while True:
        status, body = _export(ctx, token)
        if status is not None and done(status):
            return status, body
        if time.monotonic() > deadline:
            raise AssertionError(f"the export never reached the expected status; last {status!r} {body[:200]!r}")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A CloudWatch API key's secret is returned only by the call that creates or resets it, and
    it authenticates OTLP metrics ingestion until a reset replaces it with a new secret.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-OTLP-MetricsBearerTokenAuth.html
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-xsvc-cwkey-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    iam.put_user_policy(
        UserName=user, PolicyName="otlp-ingest",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["cloudwatch:CallWithBearerToken", "cloudwatch:PutMetricData"],
            "Resource": "*"}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="otlp-ingest"), "NoSuchEntity"))

    cred = iam.create_service_specific_credential(
        UserName=user, ServiceName=_SERVICE, CredentialAgeDays=1)["ServiceSpecificCredential"]
    cred_id = cred["ServiceSpecificCredentialId"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_service_specific_credential(
        UserName=user, ServiceSpecificCredentialId=cred_id), "NoSuchEntity"))
    assert re.fullmatch(r"\w{20,128}", cred_id), f"credential id has an unexpected shape: {len(cred_id)} chars"
    assert (cred["UserName"], cred["ServiceName"], cred["Status"]) == (user, _SERVICE, "Active"), (
        f"created credential reads {cred['UserName']!r}/{cred['ServiceName']!r}/{cred['Status']!r}")
    first = cred.get("ServiceCredentialSecret")
    assert isinstance(first, str) and first, "CreateServiceSpecificCredential returned no ServiceCredentialSecret"

    deadline = time.monotonic() + 60.0
    while True:  # a new credential may reach the listing late
        listed = iam.list_service_specific_credentials(UserName=user, ServiceName=_SERVICE)[
            "ServiceSpecificCredentials"]
        mine = [c for c in listed if c["ServiceSpecificCredentialId"] == cred_id]
        if mine or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert len(mine) == 1, f"ListServiceSpecificCredentials holds {len(mine)} entries for the new key"
    leaked = sorted(k for k in ("ServiceCredentialSecret", "ServicePassword") if mine[0].get(k))
    assert leaked == [], f"the listing carries secret members {leaked!r}; the secret is shown only once"

    status, body = _export_until(ctx, first, lambda s: s == 200)
    assert status == 200, f"an export with the new key answered {status!r} {body[:200]!r}"

    reset = iam.reset_service_specific_credential(
        UserName=user, ServiceSpecificCredentialId=cred_id)["ServiceSpecificCredential"]
    second = reset.get("ServiceCredentialSecret")
    assert reset["ServiceSpecificCredentialId"] == cred_id, "the reset answered for another credential id"
    assert isinstance(second, str) and second and second != first, (
        "ResetServiceSpecificCredential returned no new ServiceCredentialSecret")

    old_status, old_body = _export_until(ctx, first, lambda s: s != 200)
    new_status, new_body = _export_until(ctx, second, lambda s: s == 200)
    assert new_status == 200, f"an export with the reset secret answered {new_status!r} {new_body[:200]!r}"
    assert old_status == 403, f"the secret replaced by the reset answered {old_status!r} {old_body[:200]!r}"
    refusal = json.loads(old_body)
    assert refusal == {"code": 7, "message": "Authentication failed: invalid API key."}, (
        f"the replaced secret was refused with {refusal!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
