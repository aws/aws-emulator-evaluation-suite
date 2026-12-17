"""list-tags-resource-arn-bounds-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-resource-arn-bounds-rejected"
GROUP = "validation"
SERVICES = ["credentialbroker-control"]

_ARN_MAX = 1010
_ID_MAX = 64
_POOL_ARN = r"arn:aws[a-z-]*:credentialbroker:{region}:{account}:credentialproviderpool/[a-z0-9]{{1,64}}"
_ANY_POOL_ARN = r"arn:aws[a-z-]*:credentialbroker:[a-z0-9-]+:[0-9]{12}:credentialproviderpool/([a-z0-9]+)"
_NOT_FOUND = ("ResourceNotFoundException", "Resource not found: <pool-arn>")


def _not_found_template(message: str, pool_id: str) -> tuple[str, bool]:
    """The not-found message with its pool ARN masked, and whether that ARN names ``pool_id``."""
    found = re.findall(_ANY_POOL_ARN, message)
    return re.sub(_ANY_POOL_ARN, "<pool-arn>", message), found == [pool_id]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _budget_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(10.0, min(cap, left - 30.0))


def _wait_pool(cbc, pool_id: str, budget_s: float, *, gone: bool) -> str:
    """Poll the pool until READY (or until it reads as not found when ``gone``)."""
    deadline = time.monotonic() + budget_s
    status = None
    while True:
        try:
            status = cbc.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)["status"]
        except ClientError as exc:
            if gone and exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise
        if not gone and status in ("READY", "FAILED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"pool still {status!r} after {budget_s:.0f}s (gone={gone})")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTagsForResource answers not found for an unknown 64-character pool id, refuses a 65-character
    one as an invalid pool ARN and a 1011-character ARN by its length bound. A pool id is capped at 64,
    so no 1010-character pool ARN is valid: that ARN clears the length bound and is refused as invalid.
    """
    cbc = ctx.client("credentialbroker-control")
    name = ctx.unique_name("sim2real-behav-cbc-arnlen-")

    created = cbc.create_credential_provider_pool(name=name, tags={"sim2real": CHECK})
    pool_id, pool_arn = created["credentialProviderPoolId"], created["credentialProviderPoolArn"]
    ctx.on_cleanup(_teardown(
        lambda pid=pool_id: cbc.delete_credential_provider_pool(credentialProviderPoolIdentifier=pid),
        "ResourceNotFoundException",
    ))
    want_arn = _POOL_ARN.format(region=re.escape(ctx.region), account=ctx.account)
    assert re.fullmatch(want_arn, pool_arn), f"pool ARN {pool_arn!r} does not match {want_arn!r}"
    assert pool_arn.endswith("/" + pool_id), f"pool ARN {pool_arn!r} does not end in its id {pool_id!r}"

    status = _wait_pool(cbc, pool_id, _budget_s(ctx, 300), gone=False)
    assert status == "READY", f"pool settled in {status!r}, expected 'READY'"

    own = cbc.list_tags_for_resource(resourceArn=pool_arn)["tags"]
    assert own == {"sim2real": CHECK}, f"own pool tags were {own!r}"

    head = pool_arn[: pool_arn.rindex("/") + 1]
    id_at_limit = head + "a" * _ID_MAX
    code, message = _refusal(lambda: cbc.list_tags_for_resource(resourceArn=id_at_limit))
    template, names_it = _not_found_template(message, "a" * _ID_MAX)
    assert (code, template) == _NOT_FOUND, (
        f"an unknown pool id of {_ID_MAX} characters gave {(code, template)!r}, expected {_NOT_FOUND!r}"
    )
    assert names_it, f"the not-found message for the {_ID_MAX}-character id names another pool ARN"

    invalid = ("ValidationException", "Invalid credential provider pool ARN")
    id_over_limit = head + "a" * (_ID_MAX + 1)
    got = _refusal(lambda: cbc.list_tags_for_resource(resourceArn=id_over_limit))
    assert got == invalid, f"a pool id of {_ID_MAX + 1} characters gave {got!r}, expected {invalid!r}"

    at_limit = head + "a" * (_ARN_MAX - len(head))
    over_limit = head + "a" * (_ARN_MAX + 1 - len(head))
    assert len(at_limit) == _ARN_MAX and len(over_limit) == _ARN_MAX + 1
    got = _refusal(lambda: cbc.list_tags_for_resource(resourceArn=at_limit))
    assert got == invalid, f"a {_ARN_MAX}-character ARN gave {got!r}, expected {invalid!r}"

    got = _refusal(lambda: cbc.list_tags_for_resource(resourceArn=over_limit))
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'resourceArn' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_ARN_MAX}",
    )
    assert got == want, f"a {_ARN_MAX + 1}-character ARN gave {got!r}, expected {want!r}"

    deleted = cbc.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    assert deleted["status"] == "DELETING", f"delete answered status {deleted['status']!r}"
    _wait_pool(cbc, pool_id, _budget_s(ctx, 300), gone=True)
    code, message = _refusal(lambda: cbc.list_tags_for_resource(resourceArn=pool_arn))
    template, names_it = _not_found_template(message, pool_id)
    assert (code, template) == _NOT_FOUND, (
        f"listing tags of the deleted pool gave {(code, template)!r}, expected {_NOT_FOUND!r}"
    )
    assert names_it, "the not-found message for the deleted pool names another pool ARN"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
