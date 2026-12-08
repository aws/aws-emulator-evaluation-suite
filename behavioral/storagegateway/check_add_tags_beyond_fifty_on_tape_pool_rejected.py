"""add-tags-beyond-fifty-on-tape-pool-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-beyond-fifty-on-tape-pool-rejected"
GROUP = "tagging"
SERVICES = ["storagegateway"]

_CAP = 50


def _refusal(fn) -> tuple:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _pool_cleanup(sgw, arn: str):
    def go() -> None:
        try:
            sgw.delete_tape_pool(PoolARN=arn)
        except ClientError as exc:
            if exc.response["Error"].get("Message") == "The specified pool was not found.":
                return
            raise

    return go


def _all_tags(sgw, arn: str) -> dict:
    result: dict = {}
    req = {"ResourceARN": arn}
    while True:
        page = sgw.list_tags_for_resource(**req)
        result.update((t["Key"], t["Value"]) for t in page["Tags"])
        if not page.get("Marker") or page["Marker"] == req.get("Marker"):
            return result
        req["Marker"] = page["Marker"]


def _converge(ctx, sgw, arn: str, want: dict) -> dict:
    end = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 120.0) - 30.0))
    got = _all_tags(sgw, arn)
    while got != want:
        if time.monotonic() > end:
            raise AssertionError(f"pool tags did not reach {len(want)} expected keys; read {len(got)}: {sorted(got)!r}")
        time.sleep(1.0)
        got = _all_tags(sgw, arn)
    return got


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tape pool holds at most 50 tags: filling it to 50 and overwriting one of them succeeds,
    while adding a 51st key is refused and leaves the 50 tags unchanged.

    Reference: https://docs.aws.amazon.com/storagegateway/latest/APIReference/API_AddTagsToResource.html
    """
    sgw = ctx.client("storagegateway")
    name = ctx.unique_name("sim2realtagcap")
    pool_arn = sgw.create_tape_pool(
        PoolName=name, StorageClass="GLACIER", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["PoolARN"]
    ctx.on_cleanup(_pool_cleanup(sgw, pool_arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:storagegateway:{re.escape(ctx.region)}:{ctx.account}:tapepool/pool-[0-9A-Z]+",
        pool_arn,
    ), f"PoolARN {pool_arn!r} does not have the tape pool ARN shape"

    fill = {f"slot{i:02d}": f"v{i}" for i in range(1, _CAP)}
    ok = sgw.add_tags_to_resource(
        ResourceARN=pool_arn, Tags=[{"Key": k, "Value": v} for k, v in fill.items()]
    )
    assert ok["ResourceARN"] == pool_arn, f"filling to 50 echoed {ok['ResourceARN']!r}"
    full = {"sim2real": CHECK, **fill}
    assert len(full) == _CAP, f"the filled tag set holds {len(full)} keys, not {_CAP}"
    _converge(ctx, sgw, pool_arn, full)

    code, message = _refusal(
        lambda: sgw.add_tags_to_resource(
            ResourceARN=pool_arn, Tags=[{"Key": "overflow", "Value": "x"}]
        )
    )
    assert (code, message) == (
        "InvalidGatewayRequestException",
        f"The resultant tag set must not have more than {_CAP} user tags.",
    ), (
        f"a 51st tag key gave {code!r}: {message!r}"
    )
    after = _converge(ctx, sgw, pool_arn, full)
    assert "overflow" not in after, f"the refused key was stored: {after.get('overflow')!r}"

    swapped = sgw.add_tags_to_resource(
        ResourceARN=pool_arn, Tags=[{"Key": "slot01", "Value": "replaced"}]
    )
    assert swapped["ResourceARN"] == pool_arn, f"overwrite at the cap echoed {swapped['ResourceARN']!r}"
    _converge(ctx, sgw, pool_arn, {**full, "slot01": "replaced"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
