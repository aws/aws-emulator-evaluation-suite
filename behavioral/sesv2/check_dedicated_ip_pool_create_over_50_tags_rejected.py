"""dedicated-ip-pool-create-over-50-tags-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dedicated-ip-pool-create-over-50-tags-rejected"
GROUP = "dedicated-ips"
SERVICES = ["sesv2"]

_TAG_CAP = 50
_TAG_RULE = (
    "Maximum of 50 user tags are allowed per resource, consider reducing the number of tags in the request"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_pool(ses, name: str):
    def undo() -> None:
        try:
            ses.delete_dedicated_ip_pool(PoolName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    return undo


def _tag_set(count: int) -> list[dict]:
    """The sim2real marker plus ``count - 1`` numbered tags."""
    return [{"Key": "sim2real", "Value": CHECK}] + [
        {"Key": f"label-{i:02d}", "Value": f"value-{i:02d}"} for i in range(1, count)
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDedicatedIpPool keeps all 50 tags it is given and refuses 51 with BadRequestException,
    leaving no pool behind under the refused name.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/dedicated-ip-pools.html
    """
    ses = ctx.client("sesv2")
    at_cap = ctx.unique_name("sim2real-tags50-")
    over_cap = ctx.unique_name("sim2real-tags51-")
    arn_prefix = f"arn:{ses.meta.partition}:ses:{ctx.region}:{ctx.account}:dedicated-ip-pool/"

    full = _tag_set(_TAG_CAP)
    ses.create_dedicated_ip_pool(PoolName=at_cap, ScalingMode="STANDARD", Tags=full)
    ctx.on_cleanup(_drop_pool(ses, at_cap))
    kept = ses.list_tags_for_resource(ResourceArn=arn_prefix + at_cap)["Tags"]
    assert sorted((t["Key"], t["Value"]) for t in kept) == sorted((t["Key"], t["Value"]) for t in full), (
        f"a pool created with {len(full)} tags reads back {len(kept)}: {sorted(t['Key'] for t in kept)!r}"
    )

    def attempt():
        out = ses.create_dedicated_ip_pool(
            PoolName=over_cap, ScalingMode="STANDARD", Tags=_tag_set(_TAG_CAP + 1)
        )
        ctx.on_cleanup(_drop_pool(ses, over_cap))
        return out

    answer = _refusal(attempt)
    assert answer == ("BadRequestException", _TAG_RULE), (
        f"51 tags answered {answer!r}, expected BadRequestException {_TAG_RULE!r}"
    )

    absent = _refusal(lambda: ses.get_dedicated_ip_pool(PoolName=over_cap))
    assert absent == ("NotFoundException", f"The requested pool <{over_cap}> does not exist."), (
        f"the pool refused for its tags answered {absent!r} on read"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
