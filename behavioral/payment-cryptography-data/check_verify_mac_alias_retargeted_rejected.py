"""verify-mac-alias-retargeted-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-mac-alias-retargeted-rejected"
GROUP = "data-plane"
SERVICES = ["payment-cryptography-data"]

MESSAGE_HEX = b"acquirer advice 55120".hex().upper()
HMAC = {"Algorithm": "HMAC"}


def _teardown(undo, *not_found: str):
    """A cleanup where only the resource's own not-found code means it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_arn_shaped(ctx, arn: str) -> bool:
    """A payment-cryptography key ARN in this check's own account and Region."""
    pattern = rf"arn:[^:]+:payment-cryptography:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-z]{{16,64}}"
    return re.fullmatch(pattern, arn) is not None


def _hmac_key(ctx, pc) -> str:
    arn = pc.create_key(
        Exportable=True,
        KeyAttributes={
            "KeyAlgorithm": "HMAC_SHA256",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyUsage": "TR31_M7_HMAC_KEY",
            "KeyModesOfUse": {"Generate": True, "Verify": True},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]["KeyArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: pc.delete_key(KeyIdentifier=a, DeleteKeyInDays=3), "ResourceNotFoundException")
    )
    assert _key_arn_shaped(ctx, arn), f"CreateKey returned a KeyArn of length {len(arn)} not in key ARN form"
    return arn


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60.0))


def _until(fn, done, what: str, budget_s: float):
    """Call ``fn`` until ``done(answer)``, bounded in attempts and time."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    for _ in range(20):
        answer = fn()
        if done(answer):
            return answer
        if time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last answer {answer!r}")


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` returns; a success is itself a failure."""
    answer = fn()
    if isinstance(answer, ClientError):
        err = answer.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """After UpdateAlias points an alias at another key, VerifyMac through the alias refuses a MAC
    the first key made with VerificationFailedException, while that key's ARN still verifies it.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-managealias.html
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    first = _hmac_key(ctx, pc)
    second = _hmac_key(ctx, pc)
    assert first != second, "CreateKey returned one ARN for two distinct keys"

    alias = "alias/" + ctx.unique_name("sim2real-pcd-retarget-")
    pc.create_alias(AliasName=alias, KeyArn=first)
    ctx.on_cleanup(_teardown(lambda n=alias: pc.delete_alias(AliasName=n), "ResourceNotFoundException"))

    def generate(identifier):
        return data.generate_mac(KeyIdentifier=identifier, MessageData=MESSAGE_HEX, GenerationAttributes=HMAC)

    def verify(identifier, tag):
        return data.verify_mac(
            KeyIdentifier=identifier, MessageData=MESSAGE_HEX, Mac=tag, VerificationAttributes=HMAC
        )

    made = generate(alias)
    assert made["KeyArn"] == first, "GenerateMac through the alias answered for another key"
    old_tag = made["Mac"]
    assert verify(alias, old_tag)["KeyArn"] == first, "VerifyMac through the alias answered for another key"

    moved = pc.update_alias(AliasName=alias, KeyArn=second)["Alias"]
    assert moved["KeyArn"] == second, f"UpdateAlias left the alias on {moved['KeyArn']!r}"

    # Data-plane alias resolution converges after UpdateAlias.
    now = _until(lambda: generate(alias), lambda a: a["KeyArn"] == second,
                 "GenerateMac through the alias to resolve to the new key", _wait_s(ctx, 200.0))
    new_tag = now["Mac"]
    assert new_tag != old_tag, "two distinct HMAC keys produced the same tag over one message"

    def verify_old_through_alias():
        try:
            return verify(alias, old_tag)
        except ClientError as exc:
            return exc

    # VerifyMac resolves the alias on its own path, which converges like GenerateMac's.
    got = _refused(lambda: _until(verify_old_through_alias, lambda o: isinstance(o, ClientError),
                                  "VerifyMac through the alias to stop accepting the first key's MAC",
                                  _wait_s(ctx, 200.0)))
    assert got == ("VerificationFailedException", "Mac verification failed."), (
        f"VerifyMac through the retargeted alias with the first key's MAC gave {got!r}"
    )

    assert verify(first, old_tag)["KeyArn"] == first, "the first key no longer verifies its own MAC"
    assert verify(alias, new_tag)["KeyArn"] == second, "the alias does not verify the new key's MAC"
    assert pc.get_alias(AliasName=alias)["Alias"]["KeyArn"] == second, "GetAlias does not name the new key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
