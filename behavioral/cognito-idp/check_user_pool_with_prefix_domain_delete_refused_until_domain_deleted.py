"""user-pool-with-prefix-domain-delete-refused-until-domain-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-pool-with-prefix-domain-delete-refused-until-domain-deleted"
GROUP = "domain-lifecycle"
SERVICES = ["cognito-idp"]

_DOMAIN_IN_USE = "User pool cannot be deleted. It has a domain configured that should be deleted first."


def _budget_s(ctx, cap: float, floor: float = 20.0) -> float:
    """A wait bound under what the runner leaves this check, never below ``floor``."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(floor, min(cap, left - 30.0))


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], err.get("Message", ""), status
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _domain_view(idp, prefix: str) -> dict:
    return idp.describe_user_pool_domain(Domain=prefix)["DomainDescription"]


def _wait_domain_active(ctx, idp, prefix: str) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, 180.0)
    while True:
        view = _domain_view(idp, prefix)
        if view.get("Status") == "ACTIVE":
            return view
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {prefix!r} never became ACTIVE; last view {view!r}")
        time.sleep(2)


def _wait_domain_gone(ctx, idp, prefix: str) -> None:
    deadline = time.monotonic() + _budget_s(ctx, 180.0)
    while True:
        view = _domain_view(idp, prefix)
        if not view.get("Domain"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {prefix!r} still describes after its delete: {view!r}")
        time.sleep(2)


def _delete_domain(ctx, idp, pool_id: str, prefix: str) -> None:
    """Delete the prefix domain if it still describes, then wait until it no longer does."""
    if _domain_view(idp, prefix).get("Domain"):
        idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    _wait_domain_gone(ctx, idp, prefix)


def _create_domain(ctx, idp, pool_id: str, prefix: str, version: int) -> dict:
    out = idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=version)
    ctx.on_cleanup(lambda p=prefix: _delete_domain(ctx, idp, pool_id, p))
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A prefix domain asked for at ManagedLoginVersion 3 or 0 describes as version 1, and a user
    pool holding a domain refuses DeleteUserPool until that domain is deleted.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-assign-domain-prefix.html
    """
    idp = ctx.client("cognito-idp")
    pool_name = ctx.unique_name("sim2real-behav-cipdom-")
    pool = idp.create_user_pool(PoolName=pool_name, UserPoolTags={"sim2real": CHECK})["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool returned an Id of unexpected shape: {pool_id!r}"
    )

    first = ctx.unique_name("sim2real-behav-dom-")
    created = _create_domain(ctx, idp, pool_id, first, 3)
    assert created.get("ManagedLoginVersion") == 1, (
        f"CreateUserPoolDomain(ManagedLoginVersion=3) answered version "
        f"{created.get('ManagedLoginVersion')!r}, expected 1"
    )
    view = _wait_domain_active(ctx, idp, first)
    assert (view["Domain"], view["UserPoolId"], view.get("ManagedLoginVersion")) == (
        first, pool_id, 1
    ), f"DescribeUserPoolDomain after a version-3 create read {view!r}"

    code, msg, status = _refusal(lambda: idp.delete_user_pool(UserPoolId=pool_id))
    assert (code, msg, status) == ("InvalidParameterException", _DOMAIN_IN_USE, 400), (
        f"DeleteUserPool on a pool with a domain gave {(code, msg, status)!r}"
    )
    still = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert (still["Id"], still["Name"]) == (pool_id, pool_name), (
        f"the pool no longer describes as itself after the refused delete: {still.get('Name')!r}"
    )
    assert _domain_view(idp, first).get("Domain") == first, (
        "the refused DeleteUserPool removed the pool's domain"
    )

    _delete_domain(ctx, idp, pool_id, first)

    second = ctx.unique_name("sim2real-behav-dom-")
    created0 = _create_domain(ctx, idp, pool_id, second, 0)
    assert created0.get("ManagedLoginVersion") == 1, (
        f"CreateUserPoolDomain(ManagedLoginVersion=0) answered version "
        f"{created0.get('ManagedLoginVersion')!r}, expected 1"
    )
    view0 = _wait_domain_active(ctx, idp, second)
    assert (view0["Domain"], view0["UserPoolId"], view0.get("ManagedLoginVersion")) == (
        second, pool_id, 1
    ), f"DescribeUserPoolDomain after a version-0 create read {view0!r}"

    code, msg, status = _refusal(lambda: idp.delete_user_pool(UserPoolId=pool_id))
    assert (code, msg, status) == ("InvalidParameterException", _DOMAIN_IN_USE, 400), (
        f"DeleteUserPool on a pool with its second domain gave {(code, msg, status)!r}"
    )

    _delete_domain(ctx, idp, pool_id, second)

    idp.delete_user_pool(UserPoolId=pool_id)
    code, msg, status = _refusal(lambda: idp.describe_user_pool(UserPoolId=pool_id))
    assert (code, status) == ("ResourceNotFoundException", 400) and re.fullmatch(
        r"User pool [a-z0-9-]+_[0-9a-zA-Z]+ does not exist\.", msg
    ), f"DescribeUserPool after the delete gave {(code, msg, status)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
