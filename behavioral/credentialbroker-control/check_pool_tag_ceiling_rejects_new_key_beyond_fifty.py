"""pool-tag-ceiling-rejects-new-key-beyond-fifty."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pool-tag-ceiling-rejects-new-key-beyond-fifty"
GROUP = "tagging"
SERVICES = ["credentialbroker-control"]

# The model's TagMap bound and the API reference fix 50 user tags per resource; no adjustable
# quota governs it.
_CEILING = 50
_MAX_POLLS = 25


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _wait_ready(ctx, cb, pool_id: str) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
    for _ in range(_MAX_POLLS):
        pool = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        if pool["status"] == "READY":
            return pool
        assert pool["status"] != "FAILED", f"pool reached FAILED: {pool.get('statusReason')!r}"
        if time.monotonic() > deadline:
            break
        time.sleep(1)
    raise AssertionError(f"pool never reached READY; last status {pool['status']!r}")


def _tags_until(ctx, cb, arn: str, want: dict) -> dict:
    """ListTagsForResource polled until it equals ``want``; raises quoting the last read."""
    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    got: dict = {}
    for _ in range(_MAX_POLLS):
        got = cb.list_tags_for_resource(resourceArn=arn)["tags"]
        if got == want:
            return got
        if time.monotonic() > deadline:
            break
        time.sleep(1)
    raise AssertionError(
        f"tags never converged: {len(got)} keys, missing {sorted(set(want) - set(got))!r}, "
        f"extra {sorted(set(got) - set(want))!r}"
    )


def _delete_pool(ctx, cb, pool_id: str) -> None:
    cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
    for _ in range(_MAX_POLLS):
        try:
            cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            break
        time.sleep(1)
    raise AssertionError("pool still readable after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pool already holding 50 tags accepts a new value for an existing key but refuses a new key,
    storing nothing; once one key is removed the identical call succeeds.
    """
    cb = ctx.client("credentialbroker-control")
    name = ctx.unique_name("sim2real-behav-cbc-")

    initial = {"sim2real": CHECK}
    initial.update({f"team-{i:02d}": f"owner-{i:02d}" for i in range(1, _CEILING)})
    assert len(initial) == _CEILING

    created = cb.create_credential_provider_pool(name=name, tags=initial)
    pool_id = created["credentialProviderPoolId"]
    arn = created["credentialProviderPoolArn"]
    ctx.on_cleanup(
        _teardown(lambda pid=pool_id: _delete_pool(ctx, cb, pid), "ResourceNotFoundException")
    )
    assert pool_id.isalnum() and pool_id == pool_id.lower() and len(pool_id) <= 64, (
        f"pool id of {len(pool_id)} chars does not match [a-z0-9]{{1,64}}"
    )
    arn_shape = (
        rf"arn:aws[a-z-]*:credentialbroker:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":credentialproviderpool/{re.escape(pool_id)}"
    )
    assert re.fullmatch(arn_shape, arn), (
        f"pool ARN of {len(arn)} chars is not arn:<partition>:credentialbroker:<region>:<account>"
        ":credentialproviderpool/<id>"
    )

    _wait_ready(ctx, cb, pool_id)
    stored = _tags_until(ctx, cb, arn, initial)
    assert len(stored) == _CEILING, f"pool holds {len(stored)} tags, expected {_CEILING}"

    # Positive control: replacing an existing key's value keeps the count at the ceiling.
    replaced = dict(initial, **{"team-01": "owner-replaced"})
    cb.tag_resource(resourceArn=arn, tags={"team-01": "owner-replaced"})
    _tags_until(ctx, cb, arn, replaced)

    # The message carries no run-specific value: the fixed ceiling it names is the behavior graded.
    code, message = _refusal(lambda: cb.tag_resource(resourceArn=arn, tags={"extra-key": "x"}))
    assert (code, message) == (
        "ValidationException",
        "The resultant tag set must not have more than 50 user tags.",
    ), f"a 51st key was refused with {(code, message)!r}"

    after = cb.list_tags_for_resource(resourceArn=arn)["tags"]
    assert after == replaced, (
        f"the refused call changed the tags: extra {sorted(set(after) - set(replaced))!r}, "
        f"missing {sorted(set(replaced) - set(after))!r}"
    )

    cb.untag_resource(resourceArn=arn, tagKeys=["team-49"])
    reduced = {k: v for k, v in replaced.items() if k != "team-49"}
    later = _tags_until(ctx, cb, arn, reduced)
    assert "extra-key" not in later, "the refused key appeared on a later read"

    cb.tag_resource(resourceArn=arn, tags={"extra-key": "x"})
    final = _tags_until(ctx, cb, arn, dict(reduced, **{"extra-key": "x"}))
    assert len(final) == _CEILING, f"pool holds {len(final)} tags after the retry, expected 50"

    _delete_pool(ctx, cb, pool_id)
    code, message = _refusal(lambda: cb.list_tags_for_resource(resourceArn=arn))
    assert code == "ResourceNotFoundException", f"listing tags of the deleted pool gave {code!r}"
    # Template "Resource not found: <pool ARN>", the ARN masked to its shape around the pool id.
    assert (
        message.startswith("Resource not found: arn:aws")
        and message.endswith(f":credentialproviderpool/{pool_id}")
        and re.fullmatch(r"Resource not found: arn:aws[a-z-]*:credentialbroker:[a-z0-9-]+:[0-9]{12}"
                         r":credentialproviderpool/[a-z0-9]{1,64}", message)
    ), f"listing tags of the deleted pool gave a message of {len(message)} chars off the template"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
