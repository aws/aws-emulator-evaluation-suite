"""device-srp-answer-through-another-pools-app-client-rejected."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "device-srp-answer-through-another-pools-app-client-rejected"
GROUP = "device-auth"
SERVICES = ["cognito-idp"]

# RFC 5054 3072-bit group, the one Cognito user pools use for SRP.
_N_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
)
_N = int(_N_HEX, 16)
_G = 2
_PASSWORD = "Sim2Real-Dev1ce-Pass!"
_TAGS = {"sim2real": "device-srp-foreign-client"}
_REFUSED = ("UserNotFoundException", "User does not exist.")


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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answered = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, but it answered "
                         f"{answered.get('ChallengeName')!r}")


def _pad_hex(value) -> str:
    """Hex of an integer, even-length and sign-safe, as SRP hashes it."""
    text = value if isinstance(value, str) else format(value, "x")
    if len(text) % 2:
        text = "0" + text
    elif text[0] in "89abcdefABCDEF":
        text = "00" + text
    return text


def _hash_hex(*hex_parts: str) -> int:
    return int(hashlib.sha256(bytes.fromhex("".join(hex_parts))).hexdigest(), 16)


def _device_x(salt_hex: str, group_key: str, device_key: str, secret: str) -> int:
    inner = hashlib.sha256(f"{group_key}{device_key}:{secret}".encode()).hexdigest()
    return _hash_hex(_pad_hex(salt_hex), inner)


def _claim(group_key, device_key, secret, small_a, large_a, params) -> dict:
    """PASSWORD_CLAIM_* answer to DEVICE_PASSWORD_VERIFIER, computed from the device secret."""
    large_b = int(params["SRP_B"], 16)
    k = _hash_hex(_pad_hex(_N_HEX), _pad_hex(_G))
    u = _hash_hex(_pad_hex(large_a), _pad_hex(large_b))
    x = _device_x(params["SALT"], group_key, device_key, secret)
    shared = pow(large_b - k * pow(_G, x, _N), small_a + u * x, _N)
    prk = hmac.new(bytes.fromhex(_pad_hex(u)), bytes.fromhex(_pad_hex(shared)), hashlib.sha256).digest()
    key = hmac.new(prk, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
    now = datetime.datetime.now(datetime.timezone.utc)
    stamp = now.strftime("%a %b ") + str(now.day) + now.strftime(" %H:%M:%S UTC %Y")
    message = (group_key.encode() + device_key.encode()
               + base64.b64decode(params["SECRET_BLOCK"]) + stamp.encode())
    return {
        "PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"],
        "PASSWORD_CLAIM_SIGNATURE": base64.b64encode(
            hmac.new(key, message, hashlib.sha256).digest()).decode(),
        "TIMESTAMP": stamp,
    }


def _device_login(idp, client_id, username, device_key, budget_s) -> dict:
    """InitiateAuth with the device key until the remembered device is routed to DEVICE_SRP_AUTH."""
    deadline = time.monotonic() + budget_s
    while True:
        login = idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD, "DEVICE_KEY": device_key})
        if login.get("ChallengeName") == "DEVICE_SRP_AUTH":
            return login
        if time.monotonic() > deadline:
            raise AssertionError(f"a remembered device key was not routed to DEVICE_SRP_AUTH: "
                                 f"{login.get('ChallengeName')!r}")
        # remembered status reaches the sign-in path eventually
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A remembered device's DEVICE_SRP_AUTH answer sent through an app client of another user pool
    is refused as an unknown user; the same session answered through the device's own pool client
    still reaches DEVICE_PASSWORD_VERIFIER and completes with tokens naming the device.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-device-tracking.html
    """
    idp = ctx.client("cognito-idp")
    left = ctx.time_left()
    left = 240.0 if left is None else left
    wait_s = max(10.0, min(60.0, left / 4))
    flows = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-devhome-"), UserPoolTags=dict(_TAGS),
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False,
                             "DeviceOnlyRememberedOnUserPrompt": False},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    home = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-devhome-c-"),
        GenerateSecret=False, ExplicitAuthFlows=flows)["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda p=pool_id, c=home: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
        "ResourceNotFoundException"))

    other_pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-devaway-"), UserPoolTags=dict(_TAGS),
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False,
                             "DeviceOnlyRememberedOnUserPrompt": False},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=other_pool: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    foreign = idp.create_user_pool_client(
        UserPoolId=other_pool, ClientName=ctx.unique_name("sim2real-behav-devaway-c-"),
        GenerateSecret=False, ExplicitAuthFlows=flows)["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda p=other_pool, c=foreign: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
        "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-devhome-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda p=pool_id, u=username: idp.admin_delete_user(UserPoolId=p, Username=u),
        "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)

    first = idp.initiate_auth(
        ClientId=home, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD})
    result = first.get("AuthenticationResult") or {}
    metadata = result.get("NewDeviceMetadata") or {}
    assert metadata.get("DeviceKey") and metadata.get("DeviceGroupKey"), (
        f"a device-tracking pool returned no NewDeviceMetadata on first sign-in: {sorted(result)!r}")
    device_key, group_key = metadata["DeviceKey"], metadata["DeviceGroupKey"]

    secret = base64.b64encode(os.urandom(40)).decode()
    salt_hex = _pad_hex(os.urandom(16).hex())
    verifier = pow(_G, _device_x(salt_hex, group_key, device_key, secret), _N)
    confirmed = idp.confirm_device(
        AccessToken=result["AccessToken"], DeviceKey=device_key,
        DeviceName=ctx.unique_name("sim2real-devhome-dev-"),
        DeviceSecretVerifierConfig={
            "PasswordVerifier": base64.b64encode(bytes.fromhex(_pad_hex(verifier))).decode(),
            "Salt": base64.b64encode(bytes.fromhex(salt_hex)).decode(),
        })
    ctx.on_cleanup(_teardown(
        lambda p=pool_id, u=username, d=device_key: idp.admin_forget_device(
            UserPoolId=p, Username=u, DeviceKey=d),
        "ResourceNotFoundException", "UserNotFoundException"))
    assert confirmed["UserConfirmationNecessary"] is False, (
        f"an always-remember pool asked for user confirmation: {confirmed!r}")

    small_a = int.from_bytes(os.urandom(32), "big")
    large_a = pow(_G, small_a, _N)
    login = _device_login(idp, home, username, device_key, wait_s)
    srp_user = login["ChallengeParameters"].get("USERNAME", username)
    answer = {"USERNAME": srp_user, "DEVICE_KEY": device_key, "SRP_A": format(large_a, "x")}

    got = _refusal(lambda: idp.respond_to_auth_challenge(
        ClientId=foreign, ChallengeName="DEVICE_SRP_AUTH", Session=login["Session"],
        ChallengeResponses=answer))
    assert got == _REFUSED, (
        f"another pool's client answering the device exchange gave {got!r}, expected {_REFUSED!r}")

    device = idp.admin_get_device(UserPoolId=pool_id, Username=username, DeviceKey=device_key)
    attrs = {a["Name"]: a["Value"] for a in device["Device"].get("DeviceAttributes", [])}
    assert attrs.get("device_status") == "valid", (
        f"the refused answer left the device in status {attrs.get('device_status')!r}")

    # the legal neighbour: the identical answer through the device's own pool client
    srp = idp.respond_to_auth_challenge(
        ClientId=home, ChallengeName="DEVICE_SRP_AUTH", Session=login["Session"],
        ChallengeResponses=answer)
    assert srp.get("ChallengeName") == "DEVICE_PASSWORD_VERIFIER", (
        f"the home client's DEVICE_SRP_AUTH answer led to {srp.get('ChallengeName')!r}")
    params = srp["ChallengeParameters"]
    responses = {"USERNAME": params.get("USERNAME", srp_user), "DEVICE_KEY": device_key,
                 **_claim(group_key, device_key, secret, small_a, large_a, params)}
    verify = {"ClientId": home, "ChallengeName": "DEVICE_PASSWORD_VERIFIER",
              "ChallengeResponses": responses}
    if srp.get("Session"):
        verify["Session"] = srp["Session"]
    done = idp.respond_to_auth_challenge(**verify)
    tokens = done.get("AuthenticationResult") or {}
    assert tokens.get("AccessToken"), f"the device exchange issued no access token: {sorted(done)!r}"
    body = tokens["AccessToken"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    assert claims.get("client_id") == home, (
        f"the access token names the foreign client={claims.get('client_id') == foreign!r}, "
        "expected the home client")
    assert claims.get("device_key") == device_key, (
        f"the access token carries device_key of {len(str(claims.get('device_key')))} chars, "
        "not the remembered device")
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == username, f"the device-issued token resolves to {me['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
