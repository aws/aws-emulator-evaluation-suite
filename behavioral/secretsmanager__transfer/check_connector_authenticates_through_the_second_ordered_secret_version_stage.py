"""connector-authenticates-through-the-second-ordered-secret-version-stage."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "connector-authenticates-through-the-second-ordered-secret-version-stage"
GROUP = "connector-secret-rotation"
SERVICES = ["secretsmanager", "transfer"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _rsa_pair() -> tuple[str, str]:
    """A fresh RSA key as (PKCS#1 PEM private key, 'ssh-rsa <body>' public key)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption()).decode()
    pub = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                        serialization.PublicFormat.OpenSSH).decode()
    return pem, pub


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


def _until(read, done, *, budget_s: float, pause_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(pause_s)


def _role(ctx, iam, statements) -> str:
    """A role Transfer Family assumes, holding only the inline statements given."""
    name = ctx.unique_name("sim2real-xsvc-tfrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "transfer.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _after_iam(fn, *, tries: int = 10):
    """Call ``fn`` until a just-created role becomes usable by Transfer Family (bounded)."""
    for attempt in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException",
                                                     "InvalidRequestException"):
                raise
            if attempt == tries - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _server_state(tf, server_id: str) -> str:
    try:
        return tf.describe_server(ServerId=server_id)["Server"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "DELETED"
        raise


# poll-interval: TestConnection is limited to one request per second per account.
_TEST_PAUSE_S = 10


def _test(tf, connector_id: str) -> dict:
    out = tf.test_connection(ConnectorId=connector_id)
    return {"Status": out.get("Status"), "StatusMessage": out.get("StatusMessage")}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data",
      "plane:control")
def run(ctx) -> None:
    """With OrderedUserSecretVersionStages [AWSCURRENT, AWSPREVIOUS], a connector whose current
    secret version holds a key the server rejects still authenticates with the previous version,
    while the default single-stage list fails.

    Reference: https://docs.aws.amazon.com/transfer/latest/userguide/sftp-connector-secret-procedure.html
    Reference: https://docs.aws.amazon.com/transfer/latest/userguide/manage-sftp-connectors.html
    """
    tf = ctx.client("transfer")
    sm = ctx.client("secretsmanager")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-tfrot-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})

    host_pem, host_pub = _rsa_pair()
    old_pem, old_pub = _rsa_pair()
    new_pem, _ = _rsa_pair()

    server_id = tf.create_server(EndpointType="PUBLIC", IdentityProviderType="SERVICE_MANAGED",
                                 Protocols=["SFTP"], HostKey=host_pem, Tags=_TAGS)["ServerId"]

    def _drop_server() -> None:
        tf.delete_server(ServerId=server_id)
        _until(lambda: _server_state(tf, server_id), lambda s: s == "DELETED",
               budget_s=300, pause_s=2, what="the server to be deleted")

    ctx.on_cleanup(_drop_server)

    user_role = _role(ctx, iam, [
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"}])

    user = ctx.unique_name("sim2real-xsvc-r").lower().replace("_", "-")
    created = sm.create_secret(
        Name=f"aws/transfer/{ctx.unique_name('sim2real-xsvc-rotating-')}",
        SecretString=json.dumps({"Username": user, "PrivateKey": old_pem}), Tags=_TAGS)
    secret_arn, first_version = created["ARN"], created["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))

    access_role = _role(ctx, iam, [
        {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn}])

    _until(lambda: _server_state(tf, server_id), lambda s: s == "ONLINE",
           budget_s=900, pause_s=2, what="the server to come ONLINE")
    _after_iam(lambda: tf.create_user(
        ServerId=server_id, UserName=user, Role=user_role, HomeDirectory=f"/{bucket}",
        SshPublicKeyBody=old_pub, Tags=_TAGS))
    ctx.on_cleanup(_teardown(lambda: tf.delete_user(ServerId=server_id, UserName=user),
                             "ResourceNotFoundException"))

    host = f"{server_id}.server.transfer.{ctx.region}.amazonaws.com"
    connector_id = _after_iam(lambda: tf.create_connector(
        Url=f"sftp://{host}", AccessRole=access_role,
        SftpConfig={"UserSecretId": secret_arn, "TrustedHostKeys": [host_pub]},
        Tags=_TAGS))["ConnectorId"]
    ctx.on_cleanup(_teardown(lambda: tf.delete_connector(ConnectorId=connector_id),
                             "ResourceNotFoundException"))
    default_stages = tf.describe_connector(
        ConnectorId=connector_id)["Connector"]["SftpConfig"].get("OrderedUserSecretVersionStages")
    assert default_stages == ["AWSCURRENT"], (
        f"a connector created without a stage list describes {default_stages!r}, "
        f"expected ['AWSCURRENT']")

    first = _until(lambda: _test(tf, connector_id), lambda t: t["Status"] == "OK",
                   budget_s=420, pause_s=_TEST_PAUSE_S, what="TestConnection with the first version")

    rotated = sm.put_secret_value(
        SecretId=secret_arn, SecretString=json.dumps({"Username": user, "PrivateKey": new_pem}))
    stages = sm.describe_secret(SecretId=secret_arn)["VersionIdsToStages"]
    assert stages.get(first_version) == ["AWSPREVIOUS"], (
        f"after PutSecretValue the first version carries {stages.get(first_version)!r}, "
        f"expected ['AWSPREVIOUS']")
    assert stages.get(rotated["VersionId"]) == ["AWSCURRENT"], (
        f"the new version carries {stages.get(rotated['VersionId'])!r}, expected ['AWSCURRENT']")

    current_only = _until(lambda: _test(tf, connector_id), lambda t: t["Status"] == "ERROR",
                          budget_s=300, pause_s=_TEST_PAUSE_S,
                          what="TestConnection to fail once AWSCURRENT holds the unknown key")
    assert current_only["StatusMessage"] != first["StatusMessage"], (
        f"the failed test reported the success message {current_only['StatusMessage']!r}")

    tf.update_connector(ConnectorId=connector_id, SftpConfig={
        "OrderedUserSecretVersionStages": ["AWSCURRENT", "AWSPREVIOUS"]})
    described = tf.describe_connector(ConnectorId=connector_id)["Connector"]["SftpConfig"]
    assert described.get("OrderedUserSecretVersionStages") == ["AWSCURRENT", "AWSPREVIOUS"], (
        f"DescribeConnector lists {described.get('OrderedUserSecretVersionStages')!r}, "
        f"expected ['AWSCURRENT', 'AWSPREVIOUS'] in that order")
    assert described["UserSecretId"] == secret_arn, (
        f"updating only the stage list changed UserSecretId to {described['UserSecretId']!r}")

    fallback = _until(lambda: _test(tf, connector_id), lambda t: t["Status"] == "OK",
                      budget_s=300, pause_s=_TEST_PAUSE_S,
                      what="TestConnection to authenticate through AWSPREVIOUS")
    assert fallback == first, (
        f"the fallback connection answered {fallback!r}, the first version answered {first!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
