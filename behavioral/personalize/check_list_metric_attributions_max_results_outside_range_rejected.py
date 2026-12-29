"""list-metric-attributions-max-results-outside-range-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-metric-attributions-max-results-outside-range-rejected"
GROUP = "metric-attributions"
SERVICES = ["personalize"]

_LABEL = [{"tagKey": "sim2real", "tagValue": CHECK}]
_FIELDS = [
    {"name": "USER_ID", "type": "string"},
    {"name": "ITEM_ID", "type": "string"},
    {"name": "EVENT_TYPE", "type": "string"},
    {"name": "TIMESTAMP", "type": "long"},
]


def _rejection(send) -> tuple[str, str]:
    """``(code, message)`` that ``send()`` is refused with; an accepted request raises."""
    try:
        reply = send()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the request returned {reply!r}")


def _until_active(ctx, describe, label: str) -> dict:
    """Poll ``describe()`` until ACTIVE, failing at once on CREATE FAILED."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(300.0, left - 90.0))
    nap = 1.0
    while True:
        current = describe()
        if current["status"] == "ACTIVE":
            return current
        if current["status"] == "CREATE FAILED":
            raise AssertionError(f"{label} failed: {current.get('failureReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {current['status']!r} at the deadline")
        time.sleep(nap)
        nap = min(nap * 1.5, 2.0)


def _delete_then_gone(delete, describe, label: str, wait_s: float = 15.0):
    """Teardown: delete, then poll ``describe`` until ResourceNotFoundException."""

    def teardown() -> None:
        try:
            delete()
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        stop = time.monotonic() + wait_s
        while time.monotonic() < stop:
            try:
                describe()
            except ClientError as err:
                if err.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2.0)
        raise AssertionError(f"{label} was not gone {wait_s:.0f} s after its delete")

    return teardown


def _ignore_missing_entity(call):
    def teardown() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return teardown


def _arn_partition(ctx, arn: str, service: str, resource: str, what: str) -> str:
    """Full-match ``arn`` as ``service``'s ARN for ``resource`` in this account; return its partition."""
    region = "" if service == "iam" else re.escape(ctx.region)
    shape = re.fullmatch(
        rf"arn:(aws[a-z-]*):{service}:{region}:{ctx.account}:{re.escape(resource)}", arn
    )
    assert shape, f"{what} came back as {arn!r}, not the {service} ARN for {resource!r}"
    return shape.group(1)


def _walk(ctx, pz, size: int) -> list:
    """Every page of an unfiltered ListMetricAttributions at ``maxResults=size``, as name lists."""
    pages, token = [], None
    while True:
        if (ctx.time_left() or 900.0) < 60:
            raise AssertionError(f"paging at maxResults={size} outran the check's time")
        reply = pz.list_metric_attributions(
            maxResults=size, **({"nextToken": token} if token else {}))
        pages.append([a["name"] for a in reply["metricAttributions"]])
        token = reply.get("nextToken")
        if not token:
            return pages


def _walk_until(ctx, pz, size: int, wanted: set) -> list:
    """``_walk`` again until every name in ``wanted`` is listed (a list catches up) or 60 s pass."""
    stop = time.monotonic() + 60.0
    while True:
        pages = _walk(ctx, pz, size)
        if wanted <= {n for page in pages for n in page} or time.monotonic() > stop:
            return pages
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListMetricAttributions serves at most maxResults attributions per page at the bounds 1 and
    100, lists each group's own one under its filter, and refuses 0 and 101 with
    ValidationException naming the bound.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_ListMetricAttributions.html
    """
    pz = ctx.client("personalize")
    raw = ctx.client("personalize", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-lmarole-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "personalize.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing_entity(lambda: iam.delete_role(RoleName=role_name)))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="attribution-to-cloudwatch",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_ignore_missing_entity(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName="attribution-to-cloudwatch")))

    _arn_partition(ctx, role_arn, "iam", f"role/{role_name}", "the created role ARN")

    schema_name = ctx.unique_name("sim2real-lmasch-")
    schema = pz.create_schema(
        name=schema_name,
        schema=json.dumps({
            "type": "record",
            "name": "Interactions",
            "namespace": "com.amazonaws.personalize.schema",
            "fields": _FIELDS,
            "version": "1.0",
        }),
    )["schemaArn"]
    ctx.on_cleanup(_delete_then_gone(
        lambda: pz.delete_schema(schemaArn=schema),
        lambda: pz.describe_schema(schemaArn=schema),
        "schema",
    ))
    _arn_partition(ctx, schema, "personalize", f"schema/{schema_name}", "the schema ARN")

    # One attribution in each of two groups: the account-wide list then holds at least two.
    owned, teardowns = [], []
    for label in ("a", "b"):
        group_name = ctx.unique_name(f"sim2real-lmadg{label}-")
        group = pz.create_dataset_group(name=group_name, tags=_LABEL)["datasetGroupArn"]
        group_parts = (
            lambda g=group: pz.delete_dataset_group(datasetGroupArn=g),
            lambda g=group: pz.describe_dataset_group(datasetGroupArn=g),
            f"dataset group {label}",
        )
        ctx.on_cleanup(_delete_then_gone(*group_parts))
        _arn_partition(ctx, group, "personalize", f"dataset-group/{group_name}",
                       f"dataset group {label}'s ARN")
        _until_active(ctx, lambda g=group: pz.describe_dataset_group(
            datasetGroupArn=g)["datasetGroup"], f"dataset group {label}")

        dataset = pz.create_dataset(
            name=ctx.unique_name(f"sim2real-lmads{label}-"),
            datasetGroupArn=group,
            schemaArn=schema,
            datasetType="Interactions",
            tags=_LABEL,
        )["datasetArn"]
        dataset_parts = (
            lambda d=dataset: pz.delete_dataset(datasetArn=d),
            lambda d=dataset: pz.describe_dataset(datasetArn=d),
            f"interactions dataset {label}",
        )
        ctx.on_cleanup(_delete_then_gone(*dataset_parts))
        _arn_partition(ctx, dataset, "personalize", f"dataset/{group_name}/INTERACTIONS",
                       f"dataset {label}'s ARN")
        _until_active(ctx, lambda d=dataset: pz.describe_dataset(datasetArn=d)["dataset"],
                      f"interactions dataset {label}")

        attribution_name = ctx.unique_name(f"sim2real-lma{label}-")
        attribution = pz.create_metric_attribution(
            name=attribution_name,
            datasetGroupArn=group,
            metrics=[{"eventType": "click", "metricName": "CLICKS", "expression": "SAMPLECOUNT()"}],
            metricsOutputConfig={"roleArn": role_arn},
        )["metricAttributionArn"]
        attribution_parts = (
            lambda m=attribution: pz.delete_metric_attribution(metricAttributionArn=m),
            lambda m=attribution: pz.describe_metric_attribution(metricAttributionArn=m),
            f"metric attribution {label}",
        )
        ctx.on_cleanup(_delete_then_gone(*attribution_parts))
        _arn_partition(ctx, attribution, "personalize", f"metric-attribution/{attribution_name}",
                       f"metric attribution {label}'s ARN")
        _until_active(
            ctx,
            lambda m=attribution: pz.describe_metric_attribution(
                metricAttributionArn=m)["metricAttribution"],
            f"metric attribution {label}",
        )
        owned.append((attribution_name, group))
        teardowns[:0] = [attribution_parts, dataset_parts, group_parts]

    wanted = {name for name, _ in owned}
    group = owned[0][1]

    # Unfiltered, only this check's own attributions are graded: each listed, no page over the bound.
    for size in (1, 100):
        pages = _walk_until(ctx, pz, size, wanted)
        seen = {n for page in pages for n in page}
        assert wanted <= seen, (
            f"paging at maxResults={size} missed {len(wanted - seen)} of the check's attributions"
        )
        assert all(len(page) <= size for page in pages), (
            f"maxResults={size} served pages of sizes {[len(page) for page in pages]!r}"
        )

    for name, own_group in owned:  # a group filter lists exactly that group's own attribution
        for size in (1, 100):
            reply = pz.list_metric_attributions(datasetGroupArn=own_group, maxResults=size)
            names = [a["name"] for a in reply["metricAttributions"]]
            assert names == [name], f"group filter at maxResults={size} listed {names!r}"

    lowest, highest = 1, 100
    bounds = {
        lowest - 1: f"greater than or equal to {lowest}",
        highest + 1: f"less than or equal to {highest}",
    }
    for size, bound in bounds.items():
        got = _rejection(
            lambda s=size: raw.list_metric_attributions(datasetGroupArn=group, maxResults=s)
        )
        expected = (
            "ValidationException",
            "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
            f"Member must have value {bound}",
        )
        assert got == expected, f"maxResults={size} was refused with {got!r}, expected {expected!r}"

    # Dependents go first: a dataset with an attribution, or a group with a dataset, refuses deletion.
    for parts in teardowns:
        left = ctx.time_left()
        cap = 150.0 if left is None else max(20.0, min(150.0, left - 70.0))
        _delete_then_gone(*parts, wait_s=cap)()

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
