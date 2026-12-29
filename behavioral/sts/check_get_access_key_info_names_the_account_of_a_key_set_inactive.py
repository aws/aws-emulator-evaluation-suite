"""get-access-key-info-names-the-account-of-a-key-set-inactive."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-access-key-info-names-the-account-of-a-key-set-inactive"
GROUP = "access-key-state"
SERVICES = ["sts"]

# A key status change reaches request signing only after IAM propagates it.
_KEY_STATE_WAIT_S = 600.0
_INVALID_TOKEN = ("InvalidClientTokenId", "The security token included in the request is invalid.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_client(ctx, key_id: str, secret: str):
    return ctx.client("sts", creds={"aws_access_key_id": key_id, "aws_secret_access_key": secret})


def _await_key_state(ctx, call, *, usable: bool):
    """Call ``call`` until the key's new status shows: an answer when ``usable``, else a refusal.

    Returns the answer, or the (code, message) of the refusal.
    """
    left = ctx.time_left()
    left = 300.0 if left is None else left
    start = time.monotonic()
    deadline = start + max(10.0, min(_KEY_STATE_WAIT_S, left - 60))
    pause = 1.0
    while True:
        try:
            answer = call()
            if usable:
                return answer
        except ClientError as exc:
            err = exc.response["Error"]
            if not usable:
                return err["Code"], err.get("Message", "")
            if err["Code"] != _INVALID_TOKEN[0]:
                raise
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the key never became {'usable' if usable else 'refused'} in {time.monotonic() - start:.0f} s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetAccessKeyInfo names the owning account for an access key whether it is Active or
    Inactive, while the Inactive key itself is refused with InvalidClientTokenId.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetAccessKeyInfo.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    user = ctx.unique_name("sim2real-keystate-")
    user_arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda u=user: iam.delete_user(UserName=u), "NoSuchEntity"))
    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda u=user, k=key_id: iam.delete_access_key(UserName=u, AccessKeyId=k), "NoSuchEntity"
    ))
    assert key_id.startswith("AKIA") and len(key_id) == 20, (
        f"a long-term access key id of length {len(key_id)} does not start with AKIA"
    )
    as_key = _key_client(ctx, key_id, key["SecretAccessKey"])

    # Positive control: the Active key signs a request as its user.
    me = _await_key_state(ctx, as_key.get_caller_identity, usable=True)
    assert me["Arn"] == user_arn, f"the active key acts as an ARN of length {len(me['Arn'])}"
    while_active = sts.get_access_key_info(AccessKeyId=key_id)["Account"]
    assert while_active == ctx.account, f"GetAccessKeyInfo of the active key named {while_active!r}"

    iam.update_access_key(UserName=user, AccessKeyId=key_id, Status="Inactive")
    statuses = {
        k["AccessKeyId"]: k["Status"]
        for k in iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
    }
    assert statuses == {key_id: "Inactive"}, f"the user's keys read back as {sorted(statuses.values())!r}"
    refused = _await_key_state(ctx, as_key.get_caller_identity, usable=False)
    assert refused == _INVALID_TOKEN, f"the inactive key's own request gave {refused!r}"

    # The key's state is not part of the answer: the inactive key still resolves to its account.
    while_inactive = sts.get_access_key_info(AccessKeyId=key_id)["Account"]
    assert while_inactive == ctx.account, (
        f"GetAccessKeyInfo of the inactive key named {while_inactive!r}"
    )

    iam.update_access_key(UserName=user, AccessKeyId=key_id, Status="Active")
    back = _await_key_state(ctx, as_key.get_caller_identity, usable=True)
    assert back["Arn"] == user_arn, f"the reactivated key acts as an ARN of length {len(back['Arn'])}"
    after = sts.get_access_key_info(AccessKeyId=key_id)["Account"]
    assert after == while_active == while_inactive, (
        f"GetAccessKeyInfo answers differ across states: {while_active!r}, {while_inactive!r}, {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
