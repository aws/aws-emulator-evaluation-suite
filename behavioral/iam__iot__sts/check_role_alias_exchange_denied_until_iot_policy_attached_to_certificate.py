"""role-alias-exchange-denied-until-iot-policy-attached-to-certificate."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-alias-exchange-denied-until-iot-policy-attached-to-certificate"
GROUP = "cross-service"
SERVICES = ["iam", "iot", "sts"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_certificate(iot, certificate_id: str) -> None:
    """Deactivate a certificate, then delete it."""
    try:
        iot.update_certificate(certificateId=certificate_id, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=certificate_id, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _granted(requests, url: str, pair: tuple[str, str], verify, budget_s: float = 50.0) -> dict:
    """Request credentials until the provider answers 200; return the credentials object."""
    deadline = time.monotonic() + budget_s
    for _ in range(25):
        resp = requests.get(url, cert=pair, timeout=15, verify=verify)
        if resp.status_code == 200:
            return resp.json()["credentials"]
        if time.monotonic() > deadline:
            break
        # Role trust and policy attachment propagate; the provider answers 4xx until then.
        time.sleep(2)
    raise AssertionError(f"credentials provider never granted: last {resp.status_code} {resp.text[:200]!r}")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The credentials provider refuses a certificate with no IoT policy allowing the role alias (403).

    Once the policy is attached, the same certificate gets credentials STS reports as the aliased role.
    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/authorizing-direct-aws.html
    """
    import requests

    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-xsvc-tex-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "credentials.iot.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    alias = ctx.unique_name("sim2real-xsvc-tex-alias-")
    alias_arn = iot.create_role_alias(
        roleAlias=alias, roleArn=role["Arn"], credentialDurationSeconds=900,
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["roleAliasArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_role_alias(roleAlias=alias), "ResourceNotFoundException"))

    policy = ctx.unique_name("sim2real-xsvc-tex-policy-")
    document = {"Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "iot:AssumeRoleWithCertificate", "Resource": alias_arn}]}
    iot.create_policy(policyName=policy, policyDocument=json.dumps(document),
                      tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException"))

    keydir = tempfile.mkdtemp(prefix="sim2real-tex-")
    ctx.on_cleanup(lambda: shutil.rmtree(keydir))

    def _certificate(label: str):
        made = iot.create_keys_and_certificate(setAsActive=True)
        ctx.on_cleanup(lambda c=made["certificateId"]: _retire_certificate(iot, c))
        cert_path, key_path = os.path.join(keydir, f"{label}.crt"), os.path.join(keydir, f"{label}.key")
        with open(cert_path, "w") as fh:
            fh.write(made["certificatePem"])
        with open(key_path, "w") as fh:
            fh.write(made["keyPair"]["PrivateKey"])
        return made, (cert_path, key_path)

    def _attach(made) -> None:
        iot.attach_policy(policyName=policy, target=made["certificateArn"])
        ctx.on_cleanup(_teardown(lambda a=made["certificateArn"]: iot.detach_policy(policyName=policy, target=a),
                                 "ResourceNotFoundException"))

    host = iot.describe_endpoint(endpointType="iot:CredentialProvider")["endpointAddress"]
    url = f"{ctx.endpoint_url(host)}/role-aliases/{alias}/credentials"

    # Control: a twin certificate carrying the policy gets credentials through the same alias.
    control, control_pair = _certificate("control")
    _attach(control)
    _granted(requests, url, control_pair, ctx.http_verify)

    bare, bare_pair = _certificate("bare")
    attached = iot.list_attached_policies(target=bare["certificateArn"])["policies"]
    assert attached == [], f"a fresh certificate already lists {len(attached)} attached policy(ies)"
    denied = requests.get(url, cert=bare_pair, timeout=15, verify=ctx.http_verify)
    refusal = (denied.status_code, denied.headers.get("x-amzn-ErrorType"), denied.json().get("message"))
    assert refusal == (403, "AccessDeniedException", "Access Denied"), (
        f"a certificate with no policy got {refusal!r} from the credentials provider"
    )

    _attach(bare)
    creds = _granted(requests, url, bare_pair, ctx.http_verify)
    sts = ctx.client("sts", creds={"aws_access_key_id": creds["accessKeyId"],
                                   "aws_secret_access_key": creds["secretAccessKey"],
                                   "aws_session_token": creds["sessionToken"]})
    identity = sts.get_caller_identity()
    partition = role["Arn"].split(":")[1]
    expected_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{bare['certificateId']}"
    assert identity["Arn"] == expected_arn, (
        f"vended credentials resolve to {identity['Arn']!r}, expected the aliased role with the certificate id"
    )
    assert identity["UserId"] == f"{role['RoleId']}:{bare['certificateId']}", (
        "vended credentials' UserId is not the role id joined to the certificate id"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
