"""role-alias-duration-sets-vended-credential-expiry."""
from __future__ import annotations

import json
import os
import tempfile
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-alias-duration-sets-vended-credential-expiry"
GROUP = "credentials-provider"
SERVICES = ["iot"]

# The expiry is read against the response's own Date header; this slack absorbs its one-second
# resolution and the provider's rounding, and stays far below the 900 s step being distinguished.
_SLACK_S = 60
# A new alias, policy and role reach the credentials provider some time after their creates
# return; until then it answers 404, 403 or 400.
_PROPAGATION_TIMEOUT_S = 600.0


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
    """GET the role alias's credentials over mutual TLS with the device certificate."""
    with tempfile.TemporaryDirectory() as tmp:
        cert_path = os.path.join(tmp, "device.crt")
        key_path = os.path.join(tmp, "device.key")
        with open(cert_path, "w") as fh:
            fh.write(cert_pem)
        with open(key_path, "w") as fh:
            fh.write(key_pem)
        return requests.get(url, cert=(cert_path, key_path), verify=ctx.http_verify, timeout=30)


def _lifetime(resp: requests.Response) -> float:
    """Seconds from the response's Date to the vended credentials' expiration."""
    expiration = resp.json()["credentials"]["expiration"]
    expires = datetime.strptime(expiration, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    served = parsedate_to_datetime(resp.headers["Date"])
    return (expires - served).total_seconds()


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _lifetime_near(ctx, url, cert_pem, key_pem, want_s: int) -> float:
    """Exchange until the vended lifetime is within the slack of want_s, backing off from 2 s."""
    deadline = time.monotonic() + _budget_s(ctx, _PROPAGATION_TIMEOUT_S)
    delay = 2.0
    while True:
        resp = _exchange(ctx, url, cert_pem, key_pem)
        observed = _lifetime(resp) if resp.status_code == 200 else None
        if observed is not None and abs(observed - want_s) <= _SLACK_S:
            return observed
        if time.monotonic() + delay > deadline:
            raise AssertionError(
                f"vended credential lifetime never came within {_SLACK_S}s of {want_s}s; last answer "
                f"{resp.status_code} with lifetime {observed!r}: {resp.text[:200]!r}"
            )
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A role alias's credentialDurationSeconds reads back as set and fixes how long the credentials
    provider's credentials live; an UpdateRoleAlias of the duration changes the next credentials.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/authorizing-direct-aws.html
    """
    iam = ctx.client("iam")
    iot = ctx.client("iot")
    role_name = ctx.unique_name("sim2real-iot-vend-")
    alias = ctx.unique_name("sim2real-vend-alias-")
    policy_name = ctx.unique_name("sim2real-vend-pol-")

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
        MaxSessionDuration=7200,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    keys = iot.create_keys_and_certificate(setAsActive=True)
    cert_id = keys["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _drop_certificate(iot, cert_id), "ResourceNotFoundException"))

    created = None
    for attempt in range(10):
        try:
            created = iot.create_role_alias(
                roleAlias=alias,
                roleArn=role_arn,
                credentialDurationSeconds=900,
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A freshly created role can be unknown to IoT for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: iot.delete_role_alias(roleAlias=alias), "ResourceNotFoundException"))
    alias_arn = created["roleAliasArn"]

    described = iot.describe_role_alias(roleAlias=alias)["roleAliasDescription"]
    assert described["roleAlias"] == alias, f"DescribeRoleAlias roleAlias was {described['roleAlias']!r}"
    assert described["roleAliasArn"] == alias_arn, (
        f"DescribeRoleAlias roleAliasArn {described['roleAliasArn']!r} differs from the create's {alias_arn!r}"
    )
    assert described["roleArn"] == role_arn, f"DescribeRoleAlias roleArn was {described['roleArn']!r}"
    assert described["credentialDurationSeconds"] == 900, (
        f"DescribeRoleAlias credentialDurationSeconds was {described['credentialDurationSeconds']!r}, set 900"
    )
    assert described["owner"] == ctx.account, "DescribeRoleAlias owner is not the creating account"

    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iot:AssumeRoleWithCertificate", "Resource": alias_arn}],
    }
    iot.create_policy(policyName=policy_name, policyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy_name), "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy_name, target=keys["certificateArn"])
    ctx.on_cleanup(_teardown(
        lambda: iot.detach_policy(policyName=policy_name, target=keys["certificateArn"]),
        "ResourceNotFoundException",
    ))

    host = iot.describe_endpoint(endpointType="iot:CredentialProvider")["endpointAddress"]
    url = f"{ctx.endpoint_url(host)}/role-aliases/{alias}/credentials"
    cert_pem = keys["certificatePem"]
    key_pem = keys["keyPair"]["PrivateKey"]

    first = _lifetime_near(ctx, url, cert_pem, key_pem, 900)
    assert abs(first - 900) <= _SLACK_S, f"credentials under a 900s alias live {first!r}s"

    updated = iot.update_role_alias(roleAlias=alias, credentialDurationSeconds=1800)
    assert updated["roleAliasArn"] == alias_arn, "UpdateRoleAlias returned another alias ARN"

    reread = iot.describe_role_alias(roleAlias=alias)["roleAliasDescription"]
    assert reread["credentialDurationSeconds"] == 1800, (
        f"after the update credentialDurationSeconds reads {reread['credentialDurationSeconds']!r}, set 1800"
    )
    assert reread["roleArn"] == role_arn, f"an update of the duration alone changed roleArn to {reread['roleArn']!r}"

    second = _lifetime_near(ctx, url, cert_pem, key_pem, 1800)
    assert abs(second - 1800) <= _SLACK_S, f"credentials under an 1800s alias live {second!r}s"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
