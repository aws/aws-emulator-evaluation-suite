"""create-outpost-resolver-outpost-arn-without-instance-type-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-outpost-resolver-outpost-arn-without-instance-type-rejected"
GROUP = "validation"
SERVICES = ["route53resolver"]

# Matches the OutpostArn pattern; no Outpost with this id belongs to the account.
_OUTPOST_ID = "op-0123456789abcdef0"
_INSTANCE_TYPE = "m5.large"


def _refused(ctx, rsv, request: dict) -> tuple[str, str]:
    """The (code, message) a CreateOutpostResolver request is refused with; acceptance raises."""
    try:
        made = rsv.create_outpost_resolver(**request)
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    made_id = made.get("OutpostResolver", {}).get("Id")
    if made_id:
        ctx.on_cleanup(lambda rid=made_id: rsv.delete_outpost_resolver(Id=rid))
    raise AssertionError(f"CreateOutpostResolver was accepted, expected a refusal: {made!r}")


def _listed_names(rsv) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {}
    while True:
        page = rsv.list_outpost_resolvers(**kwargs)
        names.update(r.get("Name", "") for r in page.get("OutpostResolvers", []))
        token = page.get("NextToken")
        if not token:
            return names
        kwargs["NextToken"] = token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateOutpostResolver naming an OutpostArn but no PreferredInstanceType is refused with
    ValidationException; with both members the request passes validation and fails on the Outpost.
    """
    rsv = ctx.client("route53resolver", config=Config(parameter_validation=False))
    outpost_arn = f"arn:aws:outposts:{ctx.region}:{ctx.account}:outpost/{_OUTPOST_ID}"

    missing_name = ctx.unique_name("sim2real-behav-opr-notype-")
    code, message = _refused(ctx, rsv, {
        "CreatorRequestId": ctx.unique_name("sim2real-behav-opr-req-"),
        "Name": missing_name,
        "OutpostArn": outpost_arn,
    })
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value null at 'preferredInstanceType' failed to satisfy"
        " constraint: Member must not be null",
    ), f"OutpostArn without PreferredInstanceType gave {(code, message)!r}"

    # Legal neighbour: the same request with the instance type passes validation and is refused
    # only because the Outpost does not exist.
    full_name = ctx.unique_name("sim2real-behav-opr-full-")
    code, message = _refused(ctx, rsv, {
        "CreatorRequestId": ctx.unique_name("sim2real-behav-opr-req-"),
        "Name": full_name,
        "OutpostArn": outpost_arn,
        "PreferredInstanceType": _INSTANCE_TYPE,
    })
    assert (code, message) == (
        "ValidationException",
        f'[RSLVR-03007] Cannot find the Outpost with Arn "{outpost_arn}".',
    ), f"the complete request gave {(code, message)!r}"

    listed = _listed_names(rsv)
    leaked = sorted({missing_name, full_name} & listed)
    assert not leaked, f"refused requests left Outpost resolvers listed: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
