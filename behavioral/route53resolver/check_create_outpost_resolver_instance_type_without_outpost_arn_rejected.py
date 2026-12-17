"""create-outpost-resolver-instance-type-without-outpost-arn-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-outpost-resolver-instance-type-without-outpost-arn-rejected"
GROUP = "validation"
SERVICES = ["route53resolver"]

# An Outpost id of the documented form that the account does not hold.
_ABSENT_OUTPOST = "op-fedcba98765432100"
_TYPE = "c5.xlarge"


def _rejection(ctx, client, **request) -> tuple[str, str]:
    """Send CreateOutpostResolver and return its (code, message); a created resolver is
    registered for deletion and fails the check."""
    try:
        answer = client.create_outpost_resolver(**request)
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    created = answer.get("OutpostResolver", {}).get("Id")
    if created:
        ctx.on_cleanup(lambda i=created: client.delete_outpost_resolver(Id=i))
    raise AssertionError(f"expected CreateOutpostResolver to be refused, it returned {answer!r}")


def _resolver_names(client) -> set[str]:
    seen: set[str] = set()
    for page in client.get_paginator("list_outpost_resolvers").paginate():
        seen |= {item.get("Name", "") for item in page.get("OutpostResolvers", [])}
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PreferredInstanceType sent without an OutpostArn is refused with ValidationException
    before any Outpost lookup; adding the OutpostArn moves the refusal to the missing Outpost.
    """
    resolver = ctx.client("route53resolver", config=Config(parameter_validation=False))
    arn = f"arn:aws:outposts:{ctx.region}:{ctx.account}:outpost/{_ABSENT_OUTPOST}"

    lone_type = ctx.unique_name("sim2real-behav-opr-typeonly-")
    got = _rejection(
        ctx, resolver,
        CreatorRequestId=ctx.unique_name("sim2real-behav-opr-cr-"),
        Name=lone_type,
        PreferredInstanceType=_TYPE,
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value null at 'outpostArn' failed to satisfy"
        " constraint: Member must not be null",
    ), f"PreferredInstanceType alone was refused with {got!r}"

    paired = ctx.unique_name("sim2real-behav-opr-paired-")
    got = _rejection(
        ctx, resolver,
        CreatorRequestId=ctx.unique_name("sim2real-behav-opr-cr-"),
        Name=paired,
        PreferredInstanceType=_TYPE,
        OutpostArn=arn,
    )
    assert got == (
        "ValidationException",
        f'[RSLVR-03007] Cannot find the Outpost with Arn "{arn}".',
    ), f"PreferredInstanceType with an OutpostArn was refused with {got!r}"

    present = {lone_type, paired} & _resolver_names(resolver)
    assert not present, f"a refused create still lists Outpost resolvers {sorted(present)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
