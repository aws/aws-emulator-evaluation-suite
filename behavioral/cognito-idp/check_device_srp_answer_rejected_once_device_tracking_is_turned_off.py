"""device-srp-answer-rejected-once-device-tracking-is-turned-off."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "device-srp-answer-rejected-once-device-tracking-is-turned-off"
GROUP = "device-authentication"
SERVICES = ["cognito-idp"]

# RFC 5054 3072-bit group, the modulus Cognito user pools use for SRP; generator 2.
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
_TRACKING = {"ChallengeRequiredOnNewDevice": False, "DeviceOnlyRememberedOnUserPrompt": False}
_OFF_MESSAGE = "Device tracking not currently enabled for this pool."


def _hex(value) -> str:
    """Even-length hex with a leading 00 when the top bit is set, as SRP hashing expects."""
    h = value if isinstance(value, str) else format(value, "x")
    if len(h) % 2:
        return "0" + h
    return "00" + h if h[0] in "89abcdefABCDEF" else h


def _h(hex_str: str) -> int:
    return int(hashlib.sha256(bytes.fromhex(hex_str)).hexdigest(), 16)


def _x(salt_hex: str, group_key: str, device_key: str, secret: str) -> int:
    inner = hashlib.sha256(f"{group_key}{device_key}:{secret}".encode()).hexdigest()
    return _h(_hex(salt_hex) + inner)


def _device_verifier(group_key: str, device_key: str, secret: str):
    """The salt and verifier ConfirmDevice stores for a device secret."""
    salt_hex = _hex(os.urandom(16).hex())
    v = pow(_G, _x(salt_hex, group_key, device_key, secret), _N)
    return {
        "PasswordVerifier": base64.b64encode(bytes.fromhex(_hex(v))).decode(),
        "Salt": base64.b64encode(bytes.fromhex(salt_hex)).decode(),
    }


def _claim(params, a: int, big_a: int, group_key: str, device_key: str, secret: str) -> dict:
    """DEVICE_PASSWORD_VERIFIER answers computed from the server's SRP_B, SALT and SECRET_BLOCK."""
    big_b = int(params["SRP_B"], 16)
    u = _h(_hex(big_a) + _hex(big_b))
    k = _h("00" + _N_HEX + "0" + "2")
    x = _x(params["SALT"], group_key, device_key, secret)
    s = pow((big_b - k * pow(_G, x, _N)) % _N, a + u * x, _N)
    prk = hmac.new(bytes.fromhex(_hex(u)), bytes.fromhex(_hex(s)), hashlib.sha256).digest()
    key = hmac.new(prk, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
    now = time.gmtime()
    stamp = time.strftime("%a %b ", now) + str(now.tm_mday) + time.strftime(" %H:%M:%S UTC %Y", now)
    msg = (group_key + device_key).encode() + base64.b64decode(params["SECRET_BLOCK"]) + stamp.encode()
    return {
        "PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"],
        "PASSWORD_CLAIM_SIGNATURE": base64.b64encode(hmac.new(key, msg, hashlib.sha256).digest()).decode(),
        "TIMESTAMP": stamp,
    }


def _refusal(fn):
    """(code, message) of the refused call; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with keys {sorted(got)!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A pending DEVICE_SRP_AUTH answer is refused once the pool stops tracking devices, and the same
    answer is accepted again after tracking returns, ending in a device-verified sign-in.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devsrp-"),
        DeviceConfiguration=_TRACKING,
        UserPoolTags={"sim2real": "device-srp-tracking-off"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool), "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName="device-srp-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    member, password = "jane.doe", "Dv1ce-Sign!n-" + os.urandom(4).hex()
    idp.admin_create_user(UserPoolId=pool, Username=member, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=member, Password=password, Permanent=True)

    def password_sign_in(device_key=None):
        params = {"USERNAME": member, "PASSWORD": password}
        if device_key:
            params["DEVICE_KEY"] = device_key
        return idp.initiate_auth(ClientId=app, AuthFlow="USER_PASSWORD_AUTH", AuthParameters=params)

    first = password_sign_in()["AuthenticationResult"]
    device = first.get("NewDeviceMetadata")
    assert device, f"a tracking pool issued no NewDeviceMetadata on first sign-in: {sorted(first)!r}"
    dkey, gkey = device["DeviceKey"], device["DeviceGroupKey"]
    secret = base64.b64encode(os.urandom(40)).decode()
    idp.confirm_device(
        AccessToken=first["AccessToken"],
        DeviceKey=dkey,
        DeviceSecretVerifierConfig=_device_verifier(gkey, dkey, secret),
        DeviceName="example-laptop",
    )

    a = int.from_bytes(os.urandom(64), "big")
    big_a = pow(_G, a, _N)
    srp_answer = {"USERNAME": member, "DEVICE_KEY": dkey, "SRP_A": format(big_a, "x")}

    def device_round(session):
        """Answer DEVICE_SRP_AUTH, then prove the device secret; returns the final AuthenticationResult."""
        step = idp.respond_to_auth_challenge(
            ClientId=app, ChallengeName="DEVICE_SRP_AUTH", Session=session, ChallengeResponses=srp_answer
        )
        assert step.get("ChallengeName") == "DEVICE_PASSWORD_VERIFIER", (
            f"DEVICE_SRP_AUTH answer led to {step.get('ChallengeName')!r}, not DEVICE_PASSWORD_VERIFIER"
        )
        proof = _claim(step["ChallengeParameters"], a, big_a, gkey, dkey, secret)
        proof.update({"USERNAME": member, "DEVICE_KEY": dkey})
        # The verifier step may carry no Session; the device proof stands on its own.
        follow = {"Session": step["Session"]} if step.get("Session") else {}
        done = idp.respond_to_auth_challenge(
            ClientId=app, ChallengeName="DEVICE_PASSWORD_VERIFIER", ChallengeResponses=proof, **follow
        )
        assert "AuthenticationResult" in done, f"device proof issued no tokens: {sorted(done)!r}"
        return done["AuthenticationResult"]

    # Control: a remembered device is challenged and its SRP proof signs the user in.
    started = password_sign_in(dkey)
    assert started.get("ChallengeName") == "DEVICE_SRP_AUTH", (
        f"sign-in with a remembered device key gave {started.get('ChallengeName')!r}, not DEVICE_SRP_AUTH"
    )
    tokens = device_round(started["Session"])
    who = idp.get_user(AccessToken=tokens["AccessToken"])["Username"]
    assert who == member, f"device-verified tokens belong to {who!r}, expected {member!r}"

    # Break one thing: open a device challenge, then turn device tracking off before answering it.
    pending = password_sign_in(dkey)
    assert pending.get("ChallengeName") == "DEVICE_SRP_AUTH", (
        f"second device sign-in gave {pending.get('ChallengeName')!r}, not DEVICE_SRP_AUTH"
    )
    idp.update_user_pool(UserPoolId=pool)
    cfg = idp.describe_user_pool(UserPoolId=pool)["UserPool"].get("DeviceConfiguration")
    assert not cfg, f"UpdateUserPool without DeviceConfiguration left {cfg!r} in place"

    got = _refusal(lambda: idp.respond_to_auth_challenge(
        ClientId=app, ChallengeName="DEVICE_SRP_AUTH", Session=pending["Session"],
        ChallengeResponses=srp_answer,
    ))
    assert got == ("InvalidUserPoolConfigurationException", _OFF_MESSAGE), (
        f"answering DEVICE_SRP_AUTH with tracking off gave {got!r}"
    )
    # Without tracking the same password sign-in carrying the device key skips the device challenge.
    plain = password_sign_in(dkey)
    assert "AuthenticationResult" in plain and "ChallengeName" not in plain, (
        f"with tracking off a device-key sign-in still challenged: {plain.get('ChallengeName')!r}"
    )

    # Restore tracking: the identical DEVICE_SRP_AUTH answer is accepted and completes.
    idp.update_user_pool(UserPoolId=pool, DeviceConfiguration=_TRACKING)
    again = password_sign_in(dkey)
    assert again.get("ChallengeName") == "DEVICE_SRP_AUTH", (
        f"after tracking returned, device sign-in gave {again.get('ChallengeName')!r}"
    )
    restored = device_round(again["Session"])
    who = idp.get_user(AccessToken=restored["AccessToken"])["Username"]
    assert who == member, f"restored device sign-in tokens belong to {who!r}, expected {member!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
