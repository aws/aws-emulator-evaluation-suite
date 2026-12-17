"""admin-respond-device-srp-auth-refused-while-pool-tracks-no-devices."""
from __future__ import annotations

import base64
import hashlib
import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-respond-device-srp-auth-refused-while-pool-tracks-no-devices"
GROUP = "device-authentication"
SERVICES = ["cognito-idp"]

# The SRP-6a group user pools use: the 3072-bit MODP prime of RFC 3526 section 4, generator 2.
_PRIME = int(
    "FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1 29024E08 8A67CC74 020BBEA6 3B139B22"
    " 514A0879 8E3404DD EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245 E485B576 625E7EC6"
    " F44C42E9 A637ED6B 0BFF5CB6 F406B7ED EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D"
    " C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F 83655D23 DCA3AD96 1C62F356 208552BB"
    " 9ED52907 7096966D 670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B E39E772C 180E8603"
    " 9B2783A2 EC07A28F B5C55DF0 6F4C52C9 DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510"
    " 15728E5A 8AAAC42D AD33170D 04507A33 A85521AB DF1CBA64 ECFB8504 58DBEF0A 8AEA7157 5D060C7D"
    " B3970F85 A6E1E4C7 ABF5AE8C DB0933D7 1E8C94E0 4A25619D CEE3D226 1AD2EE6B F12FFA06 D98A0864"
    " D8760273 3EC86A64 521F2B18 177B200C BBE11757 7A615D6C 770988C0 BAD946E2 08E24FA0 74E5AB31"
    " 43DB5BFC E0FD108E 4B82D120 A93AD2CA FFFFFFFF FFFFFFFF".replace(" ", ""),
    16,
)
_TRACK_ALWAYS = {"ChallengeRequiredOnNewDevice": False, "DeviceOnlyRememberedOnUserPrompt": False}
_NOT_TRACKING = ("InvalidUserPoolConfigurationException", "Device tracking not currently enabled for this pool.")


def _padded_hex(n: int) -> str:
    """Hex of n with a leading zero byte where the high bit is set, as SRP hashes it."""
    h = format(n, "x")
    if len(h) % 2:
        h = "0" + h
    elif h[0] in "89abcdef":
        h = "00" + h
    return h


def _device_verifier(group_key: str, device_key: str, device_secret: str) -> tuple[dict, str]:
    """ConfirmDevice's verifier config for the device secret, and the salt as padded hex."""
    salt_hex = _padded_hex(int.from_bytes(secrets.token_bytes(16), "big"))
    inner = hashlib.sha256(f"{group_key}{device_key}:{device_secret}".encode()).hexdigest()
    x = int(hashlib.sha256(bytes.fromhex(salt_hex + inner)).hexdigest(), 16)
    verifier = bytes.fromhex(_padded_hex(pow(2, x, _PRIME)))
    config = {
        "PasswordVerifier": base64.b64encode(verifier).decode(),
        "Salt": base64.b64encode(bytes.fromhex(salt_hex)).decode(),
    }
    return config, salt_hex


def _refused(fn):
    """(code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An admin DEVICE_SRP_AUTH answer for a remembered device is refused once the pool stops tracking
    devices, and the identical answer again reaches DEVICE_PASSWORD_VERIFIER after tracking returns.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-device-tracking.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-dev-pool-"),
        DeviceConfiguration=_TRACK_ALWAYS,
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-dev-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = ctx.unique_name("sim2real-behav-dev-user-")
    secret = "Dv-" + secrets.token_hex(12) + "!K4"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret, Permanent=True)

    def sign_in(device_key=None) -> dict:
        params = {"USERNAME": user, "PASSWORD": secret}
        if device_key:
            params["DEVICE_KEY"] = device_key
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH", AuthParameters=params,
        )

    first = sign_in()["AuthenticationResult"]
    new_device = first.get("NewDeviceMetadata") or {}
    assert new_device.get("DeviceKey") and new_device.get("DeviceGroupKey"), (
        f"a tracking pool's first sign-in carried device metadata {new_device!r}"
    )
    device_key = new_device["DeviceKey"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-f-]{{36}}", device_key), (
        f"the issued DeviceKey does not have the Region-prefixed UUID form: {len(device_key)} chars"
    )
    config, salt_hex = _device_verifier(new_device["DeviceGroupKey"], device_key, secrets.token_urlsafe(30))
    idp.confirm_device(
        AccessToken=first["AccessToken"], DeviceKey=device_key,
        DeviceSecretVerifierConfig=config, DeviceName="kiosk-terminal",
    )
    srp_a = format(pow(2, int.from_bytes(secrets.token_bytes(32), "big"), _PRIME), "x")
    srp_answer = {"USERNAME": user, "DEVICE_KEY": device_key, "SRP_A": srp_a}

    def pending_device_challenge() -> str:
        started = sign_in(device_key)
        assert started.get("ChallengeName") == "DEVICE_SRP_AUTH", (
            f"a sign-in naming the remembered device answered {started.get('ChallengeName')!r}"
        )
        return started["Session"]

    def answer(session: str) -> dict:
        return idp.admin_respond_to_auth_challenge(
            UserPoolId=pool_id, ClientId=app, ChallengeName="DEVICE_SRP_AUTH",
            Session=session, ChallengeResponses=srp_answer,
        )

    def assert_verifier_step(step: dict, when: str) -> None:
        params = step.get("ChallengeParameters") or {}
        assert step.get("ChallengeName") == "DEVICE_PASSWORD_VERIFIER", (
            f"{when}: DEVICE_SRP_AUTH led to {step.get('ChallengeName')!r}"
        )
        assert int(params.get("SALT", "0"), 16) == int(salt_hex, 16), (
            f"{when}: the verifier step's SALT is not the one ConfirmDevice registered"
        )
        assert params.get("DEVICE_KEY") == device_key and params.get("SRP_B") and params.get("SECRET_BLOCK"), (
            f"{when}: the verifier step carried parameters {sorted(params)!r}"
        )

    assert_verifier_step(answer(pending_device_challenge()), "with tracking on")

    held = pending_device_challenge()
    idp.update_user_pool(UserPoolId=pool_id)
    settings = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("DeviceConfiguration")
    assert not settings, f"UpdateUserPool without DeviceConfiguration left {settings!r}"
    got = _refused(lambda: answer(held))
    assert got == _NOT_TRACKING, f"the admin DEVICE_SRP_AUTH answer with tracking off gave {got!r}"
    plain = sign_in(device_key)
    assert "AuthenticationResult" in plain and "ChallengeName" not in plain, (
        f"with tracking off a sign-in naming the device answered {plain.get('ChallengeName')!r}"
    )

    idp.update_user_pool(UserPoolId=pool_id, DeviceConfiguration=_TRACK_ALWAYS)
    assert_verifier_step(answer(pending_device_challenge()), "after tracking returned")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
