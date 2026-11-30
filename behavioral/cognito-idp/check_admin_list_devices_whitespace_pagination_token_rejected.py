"""admin-list-devices-whitespace-pagination-token-rejected."""
from __future__ import annotations

import base64
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-list-devices-whitespace-pagination-token-rejected"
GROUP = "device-tracking"
SERVICES = ["cognito-idp"]

SPACED_TOKEN = "next page"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {sorted(got)!r}")


def _verifier(size: int) -> str:
    """Base64 of random bytes whose top bit is clear, so they decode as a non-negative integer."""
    raw = bytearray(secrets.token_bytes(size))
    raw[0] &= 0x7F
    return base64.b64encode(bytes(raw)).decode()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminListDevices refuses a PaginationToken holding whitespace as a pattern violation, while the
    token a one-device page returned resumes the listing at the user's other device.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devpage-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False,
                             "DeviceOnlyRememberedOnUserPrompt": False},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="paging-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-twodev-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                             "UserNotFoundException"))
    password = "Pg3$" + secrets.token_urlsafe(12)
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    remembered = set()
    for label in ("desk", "phone"):
        result = idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )["AuthenticationResult"]
        assert "NewDeviceMetadata" in result, (
            f"a sign-in with no device key returned no NewDeviceMetadata: {sorted(result)!r}")
        key = result["NewDeviceMetadata"]["DeviceKey"]
        idp.confirm_device(
            AccessToken=result["AccessToken"],
            DeviceKey=key,
            DeviceName=label,
            DeviceSecretVerifierConfig={"PasswordVerifier": _verifier(64), "Salt": _verifier(16)},
        )
        ctx.on_cleanup(_teardown(
            lambda k=key: idp.admin_forget_device(UserPoolId=pool_id, Username=username,
                                                  DeviceKey=k),
            "ResourceNotFoundException"))
        remembered.add(key)
    assert len(remembered) == 2, f"two sign-ins minted {len(remembered)} distinct device key(s)"

    first = idp.admin_list_devices(UserPoolId=pool_id, Username=username, Limit=1)
    assert len(first["Devices"]) == 1, (
        f"a Limit=1 page held {len(first['Devices'])} devices, expected 1")
    token = first.get("PaginationToken")
    assert token, "a one-device page of a two-device user returned no PaginationToken"
    assert not any(ch.isspace() for ch in token), "the returned PaginationToken holds whitespace"

    code, message = _refusal(lambda: idp.admin_list_devices(
        UserPoolId=pool_id, Username=username, Limit=1, PaginationToken=SPACED_TOKEN))
    assert (code, message) == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{SPACED_TOKEN}' at 'paginationToken' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: [\\S]+",
    ), f"a PaginationToken holding a space gave {code!r}: {message!r}"

    second = idp.admin_list_devices(UserPoolId=pool_id, Username=username, Limit=1,
                                    PaginationToken=token)
    seen = {d["DeviceKey"] for d in first["Devices"] + second["Devices"]}
    assert seen == remembered, (
        f"the two pages together named {len(seen)} of the user's devices; "
        f"overlap with the confirmed set is {len(seen & remembered)}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
