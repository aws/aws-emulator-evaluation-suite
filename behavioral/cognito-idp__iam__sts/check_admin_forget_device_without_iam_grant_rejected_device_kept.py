"""admin-forget-device-without-iam-grant-rejected-device-kept."""

from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-forget-device-without-iam-grant-rejected-device-kept"
GROUP = "iam-authorization"
SERVICES = ["cognito-idp", "iam", "sts"]

_SESSION = "sim2real-device-admin"
_PASSWORD = "Harbor-Violet-73!"
# ConfirmDevice stores the SRP verifier the client derived; fixed bytes keep the request repeatable.
_VERIFIER = base64.b64encode(bytes(range(64))).decode()
_SALT = base64.b64encode(bytes(range(100, 116))).decode()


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _propagated(fn, denied: str):
    """Call ``fn``, retrying ``denied`` only while IAM propagates a new trust or grant."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != denied or attempt == 9:
                raise
        time.sleep(min(2**attempt, 15))
    raise AssertionError("unreachable")


def _device_policy(actions: list[str], pool_arn: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": pool_arn}],
        }
    )


def _device_keys(client, pool_id: str, username: str) -> set[str]:
    keys: set[str] = set()
    kwargs = {"UserPoolId": pool_id, "Username": username, "Limit": 60}
    while True:
        page = client.admin_list_devices(**kwargs)
        keys.update(d["DeviceKey"] for d in page.get("Devices", []))
        token = page.get("PaginationToken")
        if not token:
            return keys
        kwargs["PaginationToken"] = token


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """AdminForgetDevice is authorized by IAM: a session whose role grants only AdminListDevices is
    refused and the tracked device stays listed; after the role grants it, the device is forgotten.
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-devices-"),
        UserPoolTags={"sim2real": CHECK},
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": False,
        },
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="device-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )
    username = "device-owner"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )

    auth = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]
    new_device = auth.get("NewDeviceMetadata") or {}
    device_key = new_device.get("DeviceKey")
    assert device_key, f"sign-in with device tracking on returned no NewDeviceMetadata: {sorted(auth)!r}"
    idp.confirm_device(
        AccessToken=auth["AccessToken"],
        DeviceKey=device_key,
        DeviceName="sim2real-handset",
        DeviceSecretVerifierConfig={"PasswordVerifier": _VERIFIER, "Salt": _SALT},
    )

    role_name = ctx.unique_name("sim2real-xsvc-devadmin-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    policy_name = "device-admin"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=policy_name,
        PolicyDocument=_device_policy(["cognito-idp:AdminListDevices"], pool_arn),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name), "NoSuchEntity"
        )
    )

    creds = _propagated(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"],
        "AccessDenied",
    )
    admin = ctx.client(
        "cognito-idp",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )

    # A just-issued session token can be unrecognised for a moment before the grant is evaluated.
    listed = _propagated(
        lambda: _propagated(lambda: _device_keys(admin, pool_id, username), "AccessDeniedException"),
        "UnrecognizedClientException",
    )
    assert listed == {device_key}, f"the confirmed device is not the one listed: {len(listed)} listed"

    code, message = _refusal(
        lambda: admin.admin_forget_device(UserPoolId=pool_id, Username=username, DeviceKey=device_key)
    )
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"
    expected = (
        f"User: {caller} is not authorized to perform: cognito-idp:AdminForgetDevice on resource: "
        f"{pool_arn} because no identity-based policy allows the cognito-idp:AdminForgetDevice action"
    )
    assert code == "AccessDeniedException", f"AdminForgetDevice without the grant answered {code!r}"
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    kept = _device_keys(idp, pool_id, username)
    assert kept == {device_key}, f"the refused forget changed the device list: {len(kept)} listed"

    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=policy_name,
        PolicyDocument=_device_policy(
            ["cognito-idp:AdminListDevices", "cognito-idp:AdminForgetDevice"], pool_arn
        ),
    )
    _propagated(
        lambda: admin.admin_forget_device(UserPoolId=pool_id, Username=username, DeviceKey=device_key),
        "AccessDeniedException",
    )
    remaining = _device_keys(admin, pool_id, username)
    assert remaining == set(), f"{len(remaining)} device(s) still listed after the granted forget"
    code, message = _refusal(
        lambda: idp.admin_get_device(UserPoolId=pool_id, Username=username, DeviceKey=device_key)
    )
    assert code == "ResourceNotFoundException", f"reading the forgotten device answered {code!r}"
    assert message == "Device does not exist.", f"forgotten-device message was {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
