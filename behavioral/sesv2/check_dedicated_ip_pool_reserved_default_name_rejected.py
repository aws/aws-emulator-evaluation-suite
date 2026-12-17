"""dedicated-ip-pool-reserved-default-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dedicated-ip-pool-reserved-default-name-rejected"
GROUP = "dedicated-ips"
SERVICES = ["sesv2"]

# The pool SES routes standard dedicated IPs through when no other pool is named.
_DEFAULT_POOL = "ses-default-dedicated-pool"
_RESERVED_RULE = "Pool name describes either a shared or a default dedicated pool."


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDedicatedIpPool refuses the reserved default pool name with BadRequestException, and a
    pool whose name only ends with it is created; the refused name stays unreadable as a pool.

    Reference: https://repost.aws/knowledge-center/ses-dedicated-ip-default-ip-pool
    """
    ses = ctx.client("sesv2")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    neighbour = f"{ctx.unique_name('sim2real-')}-{_DEFAULT_POOL}"

    ses.create_dedicated_ip_pool(PoolName=neighbour, ScalingMode="STANDARD", Tags=marker)
    ctx.on_cleanup(_drop_pool(ses, neighbour))
    read = ses.get_dedicated_ip_pool(PoolName=neighbour)["DedicatedIpPool"]
    assert (read.get("PoolName"), read.get("ScalingMode")) == (neighbour, "STANDARD"), (
        f"the neighbour pool read back as {read!r}"
    )

    def attempt():
        out = ses.create_dedicated_ip_pool(PoolName=_DEFAULT_POOL, ScalingMode="STANDARD", Tags=marker)
        ctx.on_cleanup(_drop_pool(ses, _DEFAULT_POOL))
        return out

    answer = _refusal(attempt)
    assert answer == ("BadRequestException", _RESERVED_RULE), (
        f"creating {_DEFAULT_POOL!r} answered {answer!r}, expected BadRequestException {_RESERVED_RULE!r}"
    )

    read_back = _refusal(lambda: ses.get_dedicated_ip_pool(PoolName=_DEFAULT_POOL))
    assert read_back == ("BadRequestException", _RESERVED_RULE), (
        f"reading {_DEFAULT_POOL!r} as a pool answered {read_back!r}, expected the same reserved-name refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
