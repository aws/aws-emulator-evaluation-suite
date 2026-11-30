"""create-delivery-record-fields-over-bound-or-duplicated-refused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-delivery-record-fields-over-bound-or-duplicated-refused"
GROUP = "delivery"
SERVICES = ["logs"]

_MAX_FIELDS = 128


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
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-behav-rfb-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDelivery refuses more than 128 recordFields and a repeated field, creating nothing,
    then accepts every allowed field of the source's log type once and stores them as sent.
    """
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)

    source = ctx.unique_name("sim2real-behav-rfsrc-")
    logs.put_delivery_source(
        name=source, resourceArn=f"arn:aws:s3:::{bucket}", logType="S3_SERVER_ACCESS_LOGS"
    )
    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery_source(name=source),
                             "ResourceNotFoundException"))

    group = ctx.unique_name("sim2real-behav-rflg-")
    logs.create_log_group(logGroupName=group)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = next(
        g["logGroupArn"] for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if g["logGroupName"] == group
    )

    dest = ctx.unique_name("sim2real-behav-rfdst-")
    dest_arn = logs.put_delivery_destination(
        name=dest, deliveryDestinationType="CWL",
        deliveryDestinationConfiguration={"destinationResourceArn": group_arn},
    )["deliveryDestination"]["arn"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery_destination(name=dest),
                             "ResourceNotFoundException"))

    templates = logs.describe_configuration_templates(
        service="s3", logTypes=["S3_SERVER_ACCESS_LOGS"], deliveryDestinationTypes=["CWL"]
    )["configurationTemplates"]
    allowed = [f["name"] for t in templates for f in t.get("allowedFields", [])]
    assert len(set(allowed)) == len(allowed) > 1, (
        f"the S3 access-log template to CWL lists no distinct allowed fields: {allowed!r}"
    )

    # Every element is an allowed field, but fewer than 129 exist, so the list also repeats
    # fields; the length-constraint message, not the duplicates one, marks the refusal.
    over = [allowed[i % len(allowed)] for i in range(_MAX_FIELDS + 1)]
    got = _refusal(lambda: logs.create_delivery(
        deliverySourceName=source, deliveryDestinationArn=dest_arn, recordFields=over))
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'recordFields' failed to satisfy constraint: "
        "Member must have length less than or equal to 128",
    )
    assert got == want, f"129 recordFields were refused with {got!r}, expected {want!r}"

    repeated = [allowed[0], allowed[1], allowed[0]]
    got = _refusal(lambda: logs.create_delivery(
        deliverySourceName=source, deliveryDestinationArn=dest_arn, recordFields=repeated))
    want = ("ValidationException", "Provided record fields contain duplicates")
    assert got == want, f"a repeated record field was refused with {got!r}, expected {want!r}"

    pages = logs.get_paginator("describe_deliveries").paginate()
    listed = [d["id"] for page in pages for d in page.get("deliveries", [])
              if d.get("deliverySourceName") == source]
    assert listed == [], f"the refused CreateDelivery calls left deliveries {listed!r}"

    created = logs.create_delivery(
        deliverySourceName=source, deliveryDestinationArn=dest_arn, recordFields=allowed
    )["delivery"]
    delivery_id = created["id"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_delivery(id=delivery_id),
                             "ResourceNotFoundException"))

    stored = logs.get_delivery(id=delivery_id)["delivery"]
    assert stored.get("recordFields") == allowed, (
        f"the {len(allowed)} distinct allowed fields were stored as {stored.get('recordFields')!r}"
    )
    assert stored["deliverySourceName"] == source, (
        f"the delivery names source {stored['deliverySourceName']!r}, not its own"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
