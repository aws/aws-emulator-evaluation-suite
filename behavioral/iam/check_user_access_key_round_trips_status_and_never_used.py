"""user-access-key-round-trips-status-and-never-used."""

from __future__ import annotations

import datetime
import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "user-access-key-round-trips-status-and-never-used"
GROUP = "identity-inventory"
SERVICES = ["iam"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new access key is Active with a 40-char secret and listed alone; GetAccessKeyLastUsed
    reports it never used (no LastUsedDate, ServiceName/Region "N/A"), and Inactive round-trips
    through ListAccessKeys.
    """
    iam = ctx.client("iam")
    user, _ = _mint_user(ctx, iam, "sim2real-bap-dev-")
    key = iam.create_access_key(UserName=user)["AccessKey"]
    ctx.on_cleanup(lambda: _drop_key(iam, user, key["AccessKeyId"]))
    assert (key["UserName"], key["Status"], len(key["SecretAccessKey"])) == (user, "Active", 40), (
        f"CreateAccessKey returned user={key['UserName']!r} status={key['Status']!r} "
        f"secret length {len(key['SecretAccessKey'])}"
    )
    assert key["AccessKeyId"].startswith("AKIA"), f"a long-term key id starts AKIA: {key['AccessKeyId']!r}"

    listed = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
    assert [(k["AccessKeyId"], k["Status"], k["UserName"]) for k in listed] == [
        (key["AccessKeyId"], "Active", user)], f"ListAccessKeys returned {listed!r}"

    last = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
    used = last["AccessKeyLastUsed"]
    assert last["UserName"] == user, f"GetAccessKeyLastUsed names {last['UserName']!r}"
    assert "LastUsedDate" not in used, f"a never-used key has no LastUsedDate; got {used!r}"
    assert (used.get("ServiceName"), used.get("Region")) == ("N/A", "N/A"), (
        f"a never-used key reports ServiceName/Region N/A; got {used!r}"
    )

    iam.update_access_key(UserName=user, AccessKeyId=key["AccessKeyId"], Status="Inactive")
    after = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
    assert [k["Status"] for k in after] == ["Inactive"], f"the status change did not persist: {after!r}"


def _code(fn) -> str:
    """The AWS error code of a call real AWS MUST refuse; an unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code") or "NO_ERROR_CODE"
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


def _poll(probe, predicate, *, timeout_s, interval_s, description):
    """Bounded poll. RAISES on timeout -- never returns its last value on failure."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")


def _mint_user(ctx, iam, prefix: str) -> tuple[str, str]:
    """Create one IAM user and register its teardown immediately. Returns (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_user(UserName=name)["User"]["Arn"]
    ctx.on_cleanup(lambda: _drop_user(iam, name))
    return name, arn


def _drop_user(iam, name: str) -> None:
    """Teardown: everything that makes DeleteUser raise DeleteConflict goes first."""
    try:
        for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
            iam.delete_access_key(UserName=name, AccessKeyId=k["AccessKeyId"])
        for p in iam.list_user_policies(UserName=name)["PolicyNames"]:
            iam.delete_user_policy(UserName=name, PolicyName=p)
        for p in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]:
            iam.detach_user_policy(UserName=name, PolicyArn=p["PolicyArn"])
        for g in iam.list_groups_for_user(UserName=name)["Groups"]:
            iam.remove_user_from_group(GroupName=g["GroupName"], UserName=name)
        iam.delete_user(UserName=name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise RuntimeError(f"iam user {name}: {exc}") from exc


def _drop_key(iam, user: str, key_id: str) -> None:
    try:
        iam.delete_access_key(UserName=user, AccessKeyId=key_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise RuntimeError(f"access key {key_id}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
