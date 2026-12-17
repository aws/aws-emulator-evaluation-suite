"""storage-lens-export-and-prefix-selection-members-read-back."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "storage-lens-export-and-prefix-selection-members-read-back"
GROUP = "representation"
SERVICES = ["s3control"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetStorageLensConfiguration returns the export destination, prefix selection criteria, prefix
    delimiter and Region scope PutStorageLensConfiguration set, and the listing shows it disabled.
    """
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    account = ctx.account
    bucket = ctx.unique_name("sim2real-slexp-").lower()
    config_id = ctx.unique_name("sim2real-slexp-")

    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # The partition is read from the caller's own ARN rather than assumed.
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    destination = {
        "Format": "Parquet",
        "OutputSchemaVersion": "V_1",
        "AccountId": account,
        "Arn": f"arn:{partition}:s3:::{bucket}",
        "Prefix": "lens-reports",
        "Encryption": {"SSES3": {}},
    }
    selection = {"Delimiter": "-", "MaxDepth": 3, "MinStorageBytesPercentage": 25.0}
    # Disabled, so the configuration never collects metrics or writes an export.
    document = {
        "Id": config_id,
        "IsEnabled": False,
        "AccountLevel": {"BucketLevel": {"PrefixLevel": {"StorageMetrics": {
            "IsEnabled": True, "SelectionCriteria": dict(selection)}}}},
        "Include": {"Regions": [ctx.region]},
        "DataExport": {"S3BucketDestination": dict(destination),
                       "CloudWatchMetrics": {"IsEnabled": False}},
        "PrefixDelimiter": "-",
    }
    s3c.put_storage_lens_configuration(
        AccountId=account, ConfigId=config_id, StorageLensConfiguration=document,
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: s3c.delete_storage_lens_configuration(
        AccountId=account, ConfigId=config_id), "NoSuchConfiguration"))

    stored = s3c.get_storage_lens_configuration(
        AccountId=account, ConfigId=config_id)["StorageLensConfiguration"]
    export = stored.get("DataExport", {})
    assert export.get("S3BucketDestination") == destination, (
        "the export destination read back as "
        f"{_masked(export.get('S3BucketDestination'), account)!r}, submitted "
        f"{_masked(destination, account)!r}"
    )
    assert export.get("CloudWatchMetrics") == {"IsEnabled": False}, (
        f"CloudWatchMetrics read back as {export.get('CloudWatchMetrics')!r}"
    )
    prefix = stored.get("AccountLevel", {}).get("BucketLevel", {}).get("PrefixLevel", {})
    assert prefix.get("StorageMetrics") == {"IsEnabled": True, "SelectionCriteria": selection}, (
        f"the prefix storage metrics read back as {prefix.get('StorageMetrics')!r}, submitted "
        f"{document['AccountLevel']['BucketLevel']['PrefixLevel']['StorageMetrics']!r}"
    )
    assert stored.get("PrefixDelimiter") == "-", (
        f"PrefixDelimiter read back as {stored.get('PrefixDelimiter')!r}, submitted '-'"
    )
    assert stored.get("Include") == {"Regions": [ctx.region]}, (
        f"Include read back as {stored.get('Include')!r}, submitted the run Region alone"
    )
    assert stored.get("Id") == config_id and stored.get("IsEnabled") is False, (
        f"the configuration read back Id/IsEnabled as {stored.get('IsEnabled')!r} for "
        f"{'its own id' if stored.get('Id') == config_id else 'another id'}"
    )
    assert "Exclude" not in stored, f"an Exclude the request never sent read back: {stored!r}"

    lens_arn = stored.get("StorageLensArn")
    want_arn = f"arn:{partition}:s3:{ctx.region}:{account}:storage-lens/{config_id}"
    assert isinstance(lens_arn, str) and re.fullmatch(re.escape(want_arn), lens_arn), (
        f"GetStorageLensConfiguration reported StorageLensArn {_masked(lens_arn, account)}, "
        f"expected {_masked(want_arn, account)}"
    )

    listed = _listed_until(ctx, s3c, account, config_id)
    assert config_id in listed, "ListStorageLensConfigurations does not list the new configuration"
    assert listed[config_id].get("IsEnabled") is False, (
        f"the listing reported IsEnabled {listed[config_id].get('IsEnabled')!r}, submitted False"
    )
    assert listed[config_id].get("StorageLensArn") == lens_arn, (
        "the listing and GetStorageLensConfiguration named different ARNs for one configuration"
    )


# ===== helpers =====

def _masked(value, account):
    """``value`` as text with the account id replaced, for failure messages."""
    return repr(value).replace(account, "<account>")


def _listed_until(ctx, s3c, account, config_id):
    """Every listed configuration by id, polled until ``config_id`` appears or a deadline passes."""
    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        found = {c["Id"]: c for c in _all_configurations(s3c, account)}
        if config_id in found or time.monotonic() > deadline:
            return found
        time.sleep(2)


def _all_configurations(s3c, account):
    """Every Storage Lens configuration in the account, across all pages."""
    out = []
    token = None
    while True:
        args = {"AccountId": account}
        if token:
            args["NextToken"] = token
        page = s3c.list_storage_lens_configurations(**args)
        out.extend(page.get("StorageLensConfigurationList", []))
        token = page.get("NextToken")
        if not token:
            return out


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
