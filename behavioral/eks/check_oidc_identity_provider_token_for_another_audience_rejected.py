"""oidc-identity-provider-token-for-another-audience-rejected."""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "oidc-identity-provider-token-for-another-audience-rejected"
GROUP = "oidc-authentication"
SERVICES = ["eks"]

_USER_PREFIX = "corp-user:"
_GROUP_PREFIX = "corp-group:"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_ROUNDS = 3


def _left(ctx, cap: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - margin))


def _until(ctx, read, done, cap: float, what: str):
    """Read until ``done(value)``; the pause starts at 2 s and doubles up to 20 s."""
    deadline = time.monotonic() + _left(ctx, cap)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {cap:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cluster_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-oidcaud-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy), "NoSuchEntity"))
    return arn


def _create_cluster(eks, **kwargs) -> None:
    """A role IAM has just created is refused by EKS until it propagates."""
    pause = 2.0
    for attempt in range(10):
        try:
            eks.create_cluster(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterException" or "assume" not in err.get("Message", "") or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _delete_cluster(eks, name: str) -> None:
    eks.delete_cluster(name=name)
    deadline = time.monotonic() + 1200
    while time.monotonic() < deadline:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(15)  # poll-interval: a cluster takes minutes to delete
    raise AssertionError(f"cluster {name} still present after 1200s")


def _wait_update(ctx, eks, cluster: str, update_id: str, what: str) -> None:
    update = _until(
        ctx, lambda: eks.describe_update(name=cluster, updateId=update_id)["update"],
        lambda u: u["status"] in ("Successful", "Failed", "Cancelled"), 1500, what)
    assert update["status"] == "Successful", f"{what}: update ended {update['status']!r}: {update.get('errors')!r}"


def _disassociate(ctx, eks, cluster: str, config_name: str) -> None:
    try:
        update = eks.disassociate_identity_provider_config(
            clusterName=cluster, identityProviderConfig={"type": "oidc", "name": config_name})["update"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _wait_update(ctx, eks, cluster, update["id"], "identity provider disassociation")


def _id_token(cognito, pool_id: str, client_id: str, username: str, password: str) -> str:
    return cognito.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["IdToken"]


def _claims(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _kubeconfig(ctx, cluster: dict, workdir: str) -> str:
    """A kubeconfig for the published endpoint and CA, with a user that carries no credential."""
    ca = base64.b64decode(cluster["certificateAuthority"]["data"])
    entry: dict = {"server": ctx.endpoint_url(cluster["endpoint"])}
    if ctx.http_verify is False:
        entry["insecure-skip-tls-verify"] = True
    else:
        if isinstance(ctx.http_verify, str):
            with open(ctx.http_verify, "rb") as bundle:
                ca += b"\n" + bundle.read()
        entry["certificate-authority-data"] = base64.b64encode(ca).decode()
    config = {
        "apiVersion": "v1", "kind": "Config", "current-context": "c",
        "clusters": [{"name": "c", "cluster": entry}],
        "contexts": [{"name": "c", "context": {"cluster": "c", "user": "anonymous"}}],
        "users": [{"name": "anonymous", "user": {}}],
    }
    path = os.path.join(workdir, "kubeconfig")
    with open(path, "w") as fh:
        json.dump(config, fh)
    return path


def _whoami(ctx, kubeconfig: str, token: str) -> tuple[int, str, str]:
    """``(returncode, stdout, stderr)`` of `kubectl auth whoami`; the token itself is never returned."""
    proc = subprocess.run(["kubectl", "--kubeconfig", kubeconfig, "--token", token, "auth", "whoami", "-o", "json"],
                          env=ctx.subprocess_env(), capture_output=True, text=True, timeout=60)
    return proc.returncode, proc.stdout, proc.stderr


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "dp:native",
    "plane:data",
)
def run(ctx) -> None:
    """With an OIDC provider associated, the API server takes its client's ID token as the prefixed
    username and groups, and refuses as Unauthorized the same issuer's token for another client.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/authenticate-oidc-identity-provider.html
    """
    require_tools("kubectl")
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    cognito = ctx.client("cognito-idp")

    pool_id = cognito.create_user_pool(
        PoolName=ctx.unique_name("sim2real-oidcaud-pool-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: cognito.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[A-Za-z0-9]+", pool_id), f"user pool id has the form {pool_id!r}"
    flows = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
    configured_client = cognito.create_user_pool_client(
        UserPoolId=pool_id, ClientName="configured", ExplicitAuthFlows=flows)["UserPoolClient"]["ClientId"]
    other_client = cognito.create_user_pool_client(
        UserPoolId=pool_id, ClientName="other", ExplicitAuthFlows=flows)["UserPoolClient"]["ClientId"]
    for client_id in (configured_client, other_client):
        assert re.fullmatch(r"[A-Za-z0-9]+", client_id or ""), f"app client id has the form {client_id!r}"
    assert configured_client != other_client, "the two app clients were given the same client id"
    group = "operators"
    cognito.create_group(UserPoolId=pool_id, GroupName=group)
    username = ctx.unique_name("member-")
    password = "Pw1!" + ctx.unique_name("x")
    cognito.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    cognito.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    cognito.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName=group)
    issuer = f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"

    role_arn = _cluster_role(ctx, iam)
    network = ctx.network()
    subnets = [network.subnets[zone] for zone in network.availability_zones[:2]]
    assert len(subnets) == 2, f"an EKS cluster needs subnets in two zones; the network has {network.subnets!r}"
    cluster_name = ctx.unique_name("sim2real-oidcaud-")
    _create_cluster(eks, name=cluster_name, roleArn=role_arn,
                    resourcesVpcConfig={"subnetIds": subnets, "endpointPublicAccess": True},
                    tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _delete_cluster(eks, cluster_name), "ResourceNotFoundException"))
    cluster = _until(ctx, lambda: eks.describe_cluster(name=cluster_name)["cluster"],
                     lambda c: c["status"] in ("ACTIVE", "FAILED"), 1500, f"cluster {cluster_name} ACTIVE")
    assert cluster["status"] == "ACTIVE", f"cluster ended {cluster['status']!r}"

    config_name = ctx.unique_name("sim2real-oidcaud-idp-")
    update = eks.associate_identity_provider_config(
        clusterName=cluster_name,
        oidc={"identityProviderConfigName": config_name, "issuerUrl": issuer, "clientId": configured_client,
              "usernameClaim": "cognito:username", "usernamePrefix": _USER_PREFIX,
              "groupsClaim": "cognito:groups", "groupsPrefix": _GROUP_PREFIX},
        tags={"sim2real": CHECK},
    )["update"]
    ctx.on_cleanup(lambda: _disassociate(ctx, eks, cluster_name, config_name))
    assert re.fullmatch(_UUID, update.get("id") or ""), f"association update id has the form {update.get('id')!r}"
    assert update.get("type") == "AssociateIdentityProviderConfig", f"update type is {update.get('type')!r}"
    _wait_update(ctx, eks, cluster_name, update["id"], "identity provider association")
    described = eks.describe_identity_provider_config(
        clusterName=cluster_name, identityProviderConfig={"type": "oidc", "name": config_name},
    )["identityProviderConfig"]["oidc"]
    assert described["status"] == "ACTIVE", f"identity provider config is {described['status']!r}"
    assert described["clientId"] == configured_client, "the config read back a different clientId"

    workdir = tempfile.mkdtemp(prefix="sim2real-oidcaud-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))
    kubeconfig = _kubeconfig(ctx, cluster, workdir)

    token = _id_token(cognito, pool_id, configured_client, username, password)
    claims = _claims(token)
    assert claims["aud"] == configured_client and claims["iss"] == issuer, (
        f"the configured client's token names aud/iss {claims['aud']!r}/{claims['iss']!r}")
    # The association reaches every API server over a few minutes after the update succeeds, so
    # the configured token must authenticate on consecutive calls before another audience is tried.
    streak = [0]

    def settled(result: tuple[int, str, str]) -> bool:
        streak[0] = streak[0] + 1 if result[0] == 0 else 0
        return streak[0] >= _ROUNDS

    seen = _until(ctx, lambda: _whoami(ctx, kubeconfig, token), settled, 600,
                  f"the configured client's token authenticating on {_ROUNDS} consecutive calls")
    user = json.loads(seen[1])["status"]["userInfo"]
    assert user["username"] == _USER_PREFIX + username, (
        f"the API server named the user {user['username']!r}, expected {_USER_PREFIX + username!r}")
    assert _GROUP_PREFIX + group in user.get("groups", []), (
        f"the API server gave groups {user.get('groups')!r}; expected {_GROUP_PREFIX + group!r} among them")

    other = _id_token(cognito, pool_id, other_client, username, password)
    other_claims = _claims(other)
    assert other_claims["iss"] == issuer and other_claims["aud"] == other_client, (
        f"the other client's token names aud/iss {other_claims['aud']!r}/{other_claims['iss']!r}")
    expected = "error: You must be logged in to the server (Unauthorized)"
    for attempt in range(1, _ROUNDS + 1):
        code, out, err = _whoami(ctx, kubeconfig, other)
        assert code != 0, f"call {attempt}: a token for another audience authenticated: {out!r}"
        assert err.strip() == expected, f"call {attempt}: refusal read {err.strip()!r}, expected {expected!r}"
        # The configured token, sent right after, is accepted by the same API servers.
        code, out, err = _whoami(ctx, kubeconfig, token)
        assert code == 0, f"call {attempt}: the configured client's token stopped authenticating: {err!r}"
        assert json.loads(out)["status"]["userInfo"]["username"] == _USER_PREFIX + username, (
            f"call {attempt}: the configured client's token now reads {out!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
