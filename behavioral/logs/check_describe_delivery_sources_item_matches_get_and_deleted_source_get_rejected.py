"""describe-delivery-sources-item-matches-get-and-deleted-source-get-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-delivery-sources-item-matches-get-and-deleted-source-get-rejected"
GROUP = "delivery-sources"
SERVICES = ["logs", "s3"]

_FIELDS = (
    "arn", "deliverySourceConfiguration", "logType", "name", "resourceArns",
    "service", "status", "statusReason", "tags",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-dsrc-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region CreateBucket takes no LocationConstraint for
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda b=name: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _described(logs) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for page in logs.get_paginator("describe_delivery_sources").paginate():
        for item in page.get("deliverySources", []):
            out[item["name"]] = item
    return out


def _poll(cond, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        ok, last = cond()
        if ok:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last view {last!r}")
        time.sleep(2)


def _mismatch(item: dict, got: dict) -> dict:
    return {f: (item.get(f), got.get(f)) for f in _FIELDS if item.get(f) != got.get(f)}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Each DescribeDeliverySources item equals GetDeliverySource for that source, field by field;
    once one source is deleted its Get is refused and the listing drops it, while its sibling reads on.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeDeliverySources.html
    """
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    names, arns = [], {}
    for label in ("alpha", "beta"):
        bucket = _bucket(ctx, s3)
        name = ctx.unique_name(f"sim2real-src-{label}-")
        resp = logs.put_delivery_source(
            name=name, resourceArn=f"arn:aws:s3:::{bucket}", logType="S3_SERVER_ACCESS_LOGS",
            tags={"sim2real": CHECK, "role": label},
        )
        ctx.on_cleanup(_teardown(lambda n=name: logs.delete_delivery_source(name=n),
                                 "ResourceNotFoundException"))
        names.append(name)
        arns[name] = f"arn:aws:s3:::{bucket}"
        assert resp["deliverySource"]["name"] == name, (
            f"PutDeliverySource echoed name {resp['deliverySource'].get('name')!r}, sent {name!r}"
        )
    kept, dropped = names[1], names[0]

    def agree():
        listed = _described(logs)
        if not all(n in listed for n in names):
            return False, sorted(n for n in names if n not in listed)
        diffs = {n: _mismatch(listed[n], logs.get_delivery_source(name=n)["deliverySource"])
                 for n in names}
        return not any(diffs.values()), diffs

    _poll(agree, "every DescribeDeliverySources item equalling its GetDeliverySource")
    source_arns = {}
    for n in names:
        got = logs.get_delivery_source(name=n)["deliverySource"]
        source_arns[n] = got["arn"]
        assert got["arn"] == f"arn:aws:logs:{ctx.region}:{ctx.account}:delivery-source:{n}", (
            f"source {n!r} arn is not logs:<region>:<account>:delivery-source:<name>; "
            f"name segment {got['arn'].rsplit(':', 1)[-1]!r}"
        )
        assert got["resourceArns"] == [arns[n]], (
            f"source {n!r} reads resourceArns {got.get('resourceArns')!r}, expected [{arns[n]!r}]"
        )
        own = logs.list_tags_for_resource(resourceArn=got["arn"])["tags"]
        assert own.get("role") == ("alpha" if n == dropped else "beta"), (
            f"source {n!r} at its own arn carries tags {own!r}; its role tag belongs elsewhere"
        )
        assert got["logType"] == "S3_SERVER_ACCESS_LOGS" and got["service"] == "s3", (
            f"source {n!r} reads logType {got.get('logType')!r} service {got.get('service')!r}"
        )

    logs.delete_delivery_source(name=dropped)
    got = _refusal(lambda: logs.get_delivery_source(name=dropped))
    assert got == ("ResourceNotFoundException",
                   "Requested Delivery Source does not exist in this account."), (
        f"GetDeliverySource on the deleted source answered {got!r}"
    )
    got = _refusal(lambda: logs.list_tags_for_resource(resourceArn=source_arns[dropped]))
    assert got == ("ResourceNotFoundException",
                   "Requested Delivery Source does not exist in this account."), (
        f"ListTagsForResource on the deleted source's arn answered {got!r}"
    )

    def dropped_only():
        listed = _described(logs)
        return dropped not in listed and kept in listed, sorted(n for n in names if n in listed)

    _poll(dropped_only, "DescribeDeliverySources omitting only the deleted source")
    listed = _described(logs)
    still = logs.get_delivery_source(name=kept)["deliverySource"]
    assert _mismatch(listed[kept], still) == {}, (
        f"the surviving source's views disagree: {_mismatch(listed[kept], still)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
