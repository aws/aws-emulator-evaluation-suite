"""batch-get-resource-config-key-count-bound."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-get-resource-config-key-count-bound'
GROUP = 'validation'
SERVICES = ['config']

# The refusal echoes the submitted list, rendered per item by the service, between these fixed ends.
_HEAD = "1 validation error detected: Value '["
_TAIL = (
    "]' at 'resourceKeys' failed to satisfy constraint: "
    "Member must have length less than or equal to 100"
)


def _keys(count: int, stem: str) -> list[dict]:
    return [{"resourceType": "AWS::SQS::Queue", "resourceId": f"{stem}-{i:03d}"} for i in range(count)]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchGetResourceConfig accepts 100 resourceKeys of absent resources, answering with no items,
    and refuses 101 with a ValidationException naming the 100-key bound.
    """
    cfg = ctx.client("config")
    stem = ctx.unique_name("absent-queue-")

    at_bound = cfg.batch_get_resource_config(resourceKeys=_keys(100, stem))
    assert at_bound.get("baseConfigurationItems") == [], (
        f"100 keys of absent resources returned items: {at_bound.get('baseConfigurationItems')!r}"
    )
    assert at_bound.get("unprocessedResourceKeys") == [], (
        f"100 keys left unprocessed keys: {at_bound.get('unprocessedResourceKeys')!r}"
    )

    code, message = _refusal(lambda: cfg.batch_get_resource_config(resourceKeys=_keys(101, stem)))
    assert code == "ValidationException", f"101 keys were refused with {code!r}, not ValidationException"
    assert message.startswith(_HEAD) and message.endswith(_TAIL), (
        f"101 keys were refused with an unexpected message: {message[:120]!r} ... {message[-120:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
