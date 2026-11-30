"""confirm-device-with-access-token-of-deleted-user-rejected."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-device-with-access-token-of-deleted-user-rejected"
GROUP = "error-semantics"
SERVICES = ["cognito-idp"]

_PASSWORD = "Harbor-Lantern-93!"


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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _verifier(seed: str) -> dict:
    """A device secret verifier config: base64 salt and verifier bytes derived from ``seed``."""
    # Both are read as big-endian integers that must be positive: clear each leading bit.
    salt = bytes([0x3A]) + hashlib.sha256(f"salt:{seed}".encode()).digest()[:15]
    verifier = bytes([0x5C]) + hashlib.sha512(f"verifier:{seed}".encode()).digest()[1:]
    return {"PasswordVerifier": base64.b64encode(verifier).decode(),
            "Salt": base64.b64encode(salt).decode()}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ConfirmDevice with a still-unexpired access token of a user who has since been deleted fails
    with UserNotFoundException, while a twin user's identical confirmation is stored and listed.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-device-tracking.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devgone-"),
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False,
                             "DeviceOnlyRememberedOnUserPrompt": True},
        UserPoolTags={"sim2real": "device-deleted-user"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="kiosk-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    def signed_in(username: str) -> dict:
        idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                    Permanent=True)
        result = idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
        )["AuthenticationResult"]
        assert "NewDeviceMetadata" in result, (
            f"sign-in in a device-tracking pool returned no NewDeviceMetadata: {sorted(result)!r}"
        )
        return result

    kept = signed_in("kept-member")
    gone = signed_in("leaving-member")
    kept_key = kept["NewDeviceMetadata"]["DeviceKey"]
    gone_key = gone["NewDeviceMetadata"]["DeviceKey"]

    confirmed = idp.confirm_device(
        AccessToken=kept["AccessToken"], DeviceKey=kept_key,
        DeviceSecretVerifierConfig=_verifier(kept_key), DeviceName="front-desk",
    )
    assert confirmed.get("UserConfirmationNecessary") is True, (
        "a pool that remembers devices only on user prompt answered UserConfirmationNecessary="
        f"{confirmed.get('UserConfirmationNecessary')!r}"
    )
    listed = idp.admin_list_devices(UserPoolId=pool_id, Username="kept-member")["Devices"]
    assert [d["DeviceKey"] for d in listed] == [kept_key], (
        f"the confirmed device is not the one device listed for its user: {len(listed)} listed"
    )

    holder = idp.get_user(AccessToken=gone["AccessToken"])["Username"]
    assert holder == "leaving-member", (
        f"GetUser with the leaving user's access token named {holder!r} before the deletion"
    )

    idp.admin_delete_user(UserPoolId=pool_id, Username="leaving-member")
    missing = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username="leaving-member"))
    assert missing == ("UserNotFoundException", "User does not exist."), (
        f"AdminGetUser for the deleted user answered {missing!r}"
    )

    refused = _refusal(lambda: idp.confirm_device(
        AccessToken=gone["AccessToken"], DeviceKey=gone_key,
        DeviceSecretVerifierConfig=_verifier(gone_key), DeviceName="front-desk",
    ))
    assert refused == ("UserNotFoundException", "User does not exist."), (
        f"ConfirmDevice with the deleted user's access token answered {refused!r}"
    )

    still = idp.admin_list_devices(UserPoolId=pool_id, Username="kept-member")["Devices"]
    assert [d["DeviceKey"] for d in still] == [kept_key], (
        f"the surviving user's device list changed after the refusal: {len(still)} listed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
