"""get-device-with-token-of-reregistered-unconfirmed-user-rejected."""
from __future__ import annotations

import base64
import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-device-with-token-of-reregistered-unconfirmed-user-rejected"
GROUP = "device-tracking"
SERVICES = ["cognito-idp"]

_LABEL = {"sim2real": CHECK}


def _denied(call):
    """Return (code, message) of the refusal ``call`` raises; a success is reported as a failure."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    outcome.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but answered keys {sorted(outcome)!r}")


def _undo(action, *gone_codes):
    """Cleanup wrapper: run ``action``; only the named not-found codes count as already gone."""

    def cleanup():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _verifier_config():
    """A device verifier and salt of random bytes, each with its top bit clear so it reads as positive."""

    def positive(size):
        return base64.b64encode(bytes([secrets.randbelow(0x7F) + 1]) + secrets.token_bytes(size - 1)).decode()

    return {"PasswordVerifier": positive(256), "Salt": positive(16)}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetDevice with an access token issued before its username was deleted and signed up again
    is refused with UserNotConfirmedException while the new account is unconfirmed; once confirmed,
    that token is invalid and only the new account's own sign-in reads a device.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cip-devunc-"),
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False, "DeviceOnlyRememberedOnUserPrompt": False},
        UserPoolTags=_LABEL,
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the pool id ({len(pool_id)} chars) is not '<region>_<alphanumerics>'"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="device-reader",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), f"the client id ({len(client_id)} chars) is malformed"

    username = ctx.unique_name("sim2real-dev-owner-")
    first_password = "Fi1#" + secrets.token_hex(10)
    idp.sign_up(ClientId=client_id, Username=username, Password=first_password)
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=username)

    result = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": first_password},
    )["AuthenticationResult"]
    token = result["AccessToken"]
    device_key = result["NewDeviceMetadata"]["DeviceKey"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-f-]+", device_key), (
        f"the new device key ({len(device_key)} chars) is not '<region>_<uuid>'"
    )
    idp.confirm_device(
        AccessToken=token, DeviceKey=device_key, DeviceName="bench-laptop",
        DeviceSecretVerifierConfig=_verifier_config(),
    )

    # Positive control: the confirmed user's token reads its own device.
    seen = idp.get_device(AccessToken=token, DeviceKey=device_key)["Device"]["DeviceKey"]
    assert seen == device_key, "GetDevice for the confirmed user returned a different device key"

    idp.admin_delete_user(UserPoolId=pool_id, Username=username)
    idp.sign_up(ClientId=client_id, Username=username, Password="Se2#" + secrets.token_hex(10))
    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "UNCONFIRMED", f"the account signed up again under the name reads {status!r}"

    got = _denied(lambda: idp.get_device(AccessToken=token, DeviceKey=device_key))
    assert got == ("UserNotConfirmedException", "User is not confirmed."), (
        f"GetDevice with the earlier token while the name is unconfirmed answered {got!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "UNCONFIRMED", f"after the refused GetDevice the account reads {status!r}"

    # Confirming the new account ends the unconfirmed refusal: the earlier token is now foreign.
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=username)
    stale = _denied(lambda: idp.get_device(AccessToken=token, DeviceKey=device_key))
    assert stale == ("NotAuthorizedException", "Invalid access token."), (
        f"GetDevice with the earlier token after the new account is confirmed answered {stale!r}"
    )
    second_password = "Th3#" + secrets.token_hex(10)
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=second_password, Permanent=True)
    fresh = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": second_password},
    )["AuthenticationResult"]
    new_key = fresh["NewDeviceMetadata"]["DeviceKey"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-f-]+", new_key), (
        f"the second device key ({len(new_key)} chars) is not '<region>_<uuid>'"
    )
    assert new_key != device_key, "the new account's sign-in was handed the earlier account's device key"
    idp.confirm_device(
        AccessToken=fresh["AccessToken"], DeviceKey=new_key, DeviceName="bench-tablet",
        DeviceSecretVerifierConfig=_verifier_config(),
    )
    read = idp.get_device(AccessToken=fresh["AccessToken"], DeviceKey=new_key)["Device"]
    names = {a["Name"]: a["Value"] for a in read["DeviceAttributes"]}
    assert (read["DeviceKey"], names.get("device_name")) == (new_key, "bench-tablet"), (
        f"the confirmed account's GetDevice read device_name {names.get('device_name')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
