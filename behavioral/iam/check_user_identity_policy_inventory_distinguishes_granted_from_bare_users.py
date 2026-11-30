"""user-identity-policy-inventory-distinguishes-granted-from-bare-users."""

from __future__ import annotations

import datetime
import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "user-identity-policy-inventory-distinguishes-granted-from-bare-users"
GROUP = "identity-inventory"
SERVICES = ["iam"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For a bare user ListAttachedUserPolicies, ListUserPolicies and ListGroupsForUser each return
    a present, empty list; for a granted control user they return exactly the managed policy,
    inline policy and group it was given.
    """
    iam = ctx.client("iam")
    bare, _ = _mint_user(ctx, iam, "sim2real-bap-stg-")
    granted, _ = _mint_user(ctx, iam, "sim2real-bap-granted-")

    group = ctx.unique_name("sim2real-bap-grp-")
    iam.create_group(GroupName=group)
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_group(GroupName=group)))
    iam.add_user_to_group(GroupName=group, UserName=granted)
    ctx.on_cleanup(lambda: _quiet(lambda: iam.remove_user_from_group(GroupName=group,
                                                                      UserName=granted)))
    managed = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
    iam.attach_user_policy(UserName=granted, PolicyArn=managed)
    iam.put_user_policy(UserName=granted, PolicyName="inline-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}]}))

    def inventory(user: str) -> dict:
        att = iam.list_attached_user_policies(UserName=user)
        inl = iam.list_user_policies(UserName=user)
        grp = iam.list_groups_for_user(UserName=user)
        assert all(k in r for r, k in ((att, "AttachedPolicies"), (inl, "PolicyNames"),
                                       (grp, "Groups"))), (
            f"each list call must carry its member even when empty; got {att!r} {inl!r} {grp!r}"
        )
        return {"attached": [(p["PolicyName"], p["PolicyArn"]) for p in att["AttachedPolicies"]],
                "inline": inl["PolicyNames"],
                "groups": [g["GroupName"] for g in grp["Groups"]]}

    got_bare = inventory(bare)
    assert got_bare == {"attached": [], "inline": [], "groups": []}, (
        f"the bare user holds nothing; its inventory came back {got_bare!r}"
    )
    got_granted = inventory(granted)
    assert got_granted == {"attached": [("AmazonS3ReadOnlyAccess", managed)],
                           "inline": ["inline-read"], "groups": [group]}, (
        f"control: the granted user's inventory came back {got_granted!r}"
    )


def _quiet(fn) -> None:
    """Teardown: tolerate the entity already being gone (the user teardown also detaches)."""
    try:
        fn()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise RuntimeError(f"{exc}") from exc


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
            print(f"access key {key_id}: {exc}", file=sys.stderr)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
