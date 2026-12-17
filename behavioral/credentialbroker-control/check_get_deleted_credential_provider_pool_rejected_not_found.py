"""get-deleted-credential-provider-pool-rejected-not-found."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-deleted-credential-provider-pool-rejected-not-found"
GROUP = "lifecycle"
SERVICES = ["credentialbroker-control"]


def _seconds(ctx, fallback: float) -> float:
    left = ctx.time_left()
    return fallback if left is None else max(10.0, min(fallback, left - 30.0))


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _status_becomes_ready(cb, pool_id: str, budget_s: float) -> dict:
    stop = time.monotonic() + budget_s
    while True:
        pool = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        if pool["status"] == "READY":
            return pool
        if pool["status"] == "FAILED" or time.monotonic() > stop:
            raise AssertionError(f"pool never became READY; last status {pool['status']!r}")
        time.sleep(2)


def _gone(cb, pool_id: str, budget_s: float) -> tuple[str, str]:
    """Poll GetCredentialProviderPool until it refuses, returning that refusal."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            pool = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message", "")
        if time.monotonic() > stop:
            raise AssertionError(f"deleted pool still readable, status {pool['status']!r}")
        time.sleep(2)


def _unlisted(cb, name: str, pool_id: str, budget_s: float) -> None:
    """Poll ListCredentialProviderPools by name until the deleted pool no longer appears."""
    pager = cb.get_paginator("list_credential_provider_pools")
    stop = time.monotonic() + budget_s
    while True:
        listed = [p["credentialProviderPoolId"]
                  for page in pager.paginate(nameContains=name) for p in page["items"]]
        if pool_id not in listed:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"deleted pool still listed among {len(listed)} item(s)")
        time.sleep(2)


def _drop_pool(cb, pool_id: str) -> None:
    try:
        cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _gone(cb, pool_id, 15.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once a pool is deleted, reading or updating it is refused as not found, and its name is free.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/credential-broker-setup.html
    """
    cb = ctx.client("credentialbroker-control")
    name = ctx.unique_name("sim2real-cbgone-")

    made = cb.create_credential_provider_pool(
        name=name, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK}
    )
    pool_id = made["credentialProviderPoolId"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(cb, pid))
    assert re.fullmatch(r"[a-z0-9]{1,64}", pool_id), f"pool id has shape {pool_id!r}"
    arn_re = (
        rf"arn:aws[a-z-]*:credentialbroker:{re.escape(ctx.region)}:{ctx.account}"
        rf":credentialproviderpool/{re.escape(pool_id)}"
    )
    assert re.fullmatch(arn_re, made["credentialProviderPoolArn"]), (
        f"pool ARN does not embed region, account and id: {made['credentialProviderPoolArn']!r}"
    )

    live = _status_becomes_ready(cb, pool_id, _seconds(ctx, 180.0))
    assert live["name"] == name, f"live pool read back name {live['name']!r}, expected {name!r}"

    deleted = cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    assert deleted["credentialProviderPoolId"] == pool_id, (
        f"delete answered for a different pool id: shape {deleted['credentialProviderPoolId']!r}"
    )

    got = _gone(cb, pool_id, _seconds(ctx, 180.0))
    assert got == ("ResourceNotFoundException", f"CredentialProviderPool [{pool_id}] not found"), (
        f"reading the deleted pool gave {got!r}"
    )

    upd = _refusal(lambda: cb.update_credential_provider_pool(
        credentialProviderPoolIdentifier=pool_id, name=name + "-r"))
    assert upd == ("ResourceNotFoundException", f"CredentialProviderPool [{pool_id}] not found"), (
        f"renaming the deleted pool gave {upd!r}"
    )

    _unlisted(cb, name, pool_id, _seconds(ctx, 120.0))

    again = cb.create_credential_provider_pool(
        name=name, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK}
    )
    new_id = again["credentialProviderPoolId"]
    ctx.on_cleanup(lambda pid=new_id: _drop_pool(cb, pid))
    assert re.fullmatch(r"[a-z0-9]{1,64}", new_id), f"second pool id has shape {new_id!r}"
    assert new_id != pool_id, "the reused name was given the deleted pool's id"
    reborn = _status_becomes_ready(cb, new_id, _seconds(ctx, 180.0))
    assert reborn["name"] == name, f"name reuse read back {reborn['name']!r}, expected {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
