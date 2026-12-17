"""role-alias-duration-above-role-max-session-rejected."""
from __future__ import annotations

import json
import os
import tempfile
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-alias-duration-above-role-max-session-rejected"
GROUP = "credentials-provider"
SERVICES = ["iot"]

# A new alias, policy and role reach the credentials provider some time after their creates
# return; until then it answers 404, 403 or 400.
_PROPAGATION_TIMEOUT_S = 600.0
_OVER_MAX = "The requested CredentialDurationSeconds exceeds the MaxSessionDuration set for the role"


def _teardown(undo, *not_found: str):
    """Run undo(); only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_certificate(iot, cert_id: str) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id)


def _exchange(ctx, url: str, cert_pem: str, key_pem: str) -> requests.Response:
    """GET a role alias's credentials over mutual TLS with the device certificate."""
    with tempfile.TemporaryDirectory() as tmp:
        cert_path = os.path.join(tmp, "device.crt")
        key_path = os.path.join(tmp, "device.key")
        with open(cert_path, "w") as fh:
            fh.write(cert_pem)
        with open(key_path, "w") as fh:
            fh.write(key_pem)
        return requests.get(url, cert=(cert_path, key_path), verify=ctx.http_verify, timeout=30)


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _message(resp: requests.Response):
    try:
        return resp.json().get("message")
    except ValueError:
        return None


def _settled(ctx, url, cert_pem, key_pem, settled) -> requests.Response:
    """Exchange until settled(resp) holds or the propagation wait ends, backing off from 2 s."""
    deadline = time.monotonic() + _budget_s(ctx, _PROPAGATION_TIMEOUT_S)
    delay = 2.0
    while True:
        resp = _exchange(ctx, url, cert_pem, key_pem)
        if settled(resp) or time.monotonic() + delay > deadline:
            return resp
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _make_alias(iot, alias: str, role_arn: str, duration: int) -> str:
    for attempt in range(10):
        try:
            return iot.create_role_alias(
                roleAlias=alias,
                roleArn=role_arn,
                credentialDurationSeconds=duration,
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )["roleAliasArn"]
        except ClientError as exc:
            # A freshly created role can be unknown to IoT for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A role alias whose credentialDurationSeconds exceeds its role's MaxSessionDuration vends no
    credentials, while a twin alias at the role's maximum does; lowering the duration restores it.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/authorizing-direct-aws.html
    """
    iam = ctx.client("iam")
    iot = ctx.client("iot")
    role_name = ctx.unique_name("sim2real-iot-maxs-")
    within = ctx.unique_name("sim2real-maxs-ok-")
    beyond = ctx.unique_name("sim2real-maxs-over-")
    policy_name = ctx.unique_name("sim2real-maxs-pol-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "credentials.iot.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        MaxSessionDuration=3600,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    keys = iot.create_keys_and_certificate(setAsActive=True)
    cert_id = keys["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _drop_certificate(iot, cert_id), "ResourceNotFoundException"))

    within_arn = _make_alias(iot, within, role_arn, 3600)
    ctx.on_cleanup(_teardown(lambda: iot.delete_role_alias(roleAlias=within), "ResourceNotFoundException"))
    beyond_arn = _make_alias(iot, beyond, role_arn, 7200)
    ctx.on_cleanup(_teardown(lambda: iot.delete_role_alias(roleAlias=beyond), "ResourceNotFoundException"))

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "iot:AssumeRoleWithCertificate",
            "Resource": [within_arn, beyond_arn],
        }],
    }
    iot.create_policy(policyName=policy_name, policyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy_name), "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy_name, target=keys["certificateArn"])
    ctx.on_cleanup(_teardown(
        lambda: iot.detach_policy(policyName=policy_name, target=keys["certificateArn"]),
        "ResourceNotFoundException",
    ))

    host = iot.describe_endpoint(endpointType="iot:CredentialProvider")["endpointAddress"]
    base = ctx.endpoint_url(host)
    cert_pem = keys["certificatePem"]
    key_pem = keys["keyPair"]["PrivateKey"]

    control = _settled(ctx, f"{base}/role-aliases/{within}/credentials", cert_pem, key_pem,
                            lambda r: r.status_code == 200)
    assert control.status_code == 200, (
        f"the alias at the role's maximum answered {control.status_code}: {control.text[:300]!r}"
    )
    assert control.json()["credentials"]["accessKeyId"], "the control exchange carried no access key id"

    refused = _settled(ctx, f"{base}/role-aliases/{beyond}/credentials", cert_pem, key_pem,
                            lambda r: r.status_code == 200 or _message(r) == _OVER_MAX)
    assert refused.status_code == 400, (
        f"the alias above the role's maximum answered {refused.status_code}: {refused.text[:300]!r}"
    )
    body = refused.json()
    assert body.get("message") == _OVER_MAX, f"refusal message was {body.get('message')!r}"
    assert "credentials" not in body, "the refused exchange still carried credentials"

    # The alias itself was accepted as written: the bound is applied when credentials are vended.
    kept = iot.describe_role_alias(roleAlias=beyond)["roleAliasDescription"]
    assert kept["credentialDurationSeconds"] == 7200, (
        f"the refused alias's duration reads {kept['credentialDurationSeconds']!r}, set 7200"
    )

    iot.update_role_alias(roleAlias=beyond, credentialDurationSeconds=3600)
    lowered = iot.describe_role_alias(roleAlias=beyond)["roleAliasDescription"]
    assert lowered["credentialDurationSeconds"] == 3600, (
        f"after lowering, the duration reads {lowered['credentialDurationSeconds']!r}, set 3600"
    )
    restored = _settled(ctx, f"{base}/role-aliases/{beyond}/credentials", cert_pem, key_pem,
                             lambda r: r.status_code == 200)
    assert restored.status_code == 200, (
        f"the lowered alias still answered {restored.status_code}: {restored.text[:300]!r}"
    )
    assert restored.json()["credentials"]["accessKeyId"], "the restored exchange carried no access key id"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
