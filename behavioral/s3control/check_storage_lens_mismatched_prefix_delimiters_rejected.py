"""storage-lens-mismatched-prefix-delimiters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "storage-lens-mismatched-prefix-delimiters-rejected"
GROUP = "validation"
SERVICES = ["s3control"]


def _document(config_id, prefix_delimiter, selection_delimiter):
    """A disabled configuration whose two delimiters are the ones given."""
    return {
        "Id": config_id,
        "IsEnabled": False,
        "AccountLevel": {"BucketLevel": {"PrefixLevel": {"StorageMetrics": {
            "IsEnabled": True,
            "SelectionCriteria": {"Delimiter": selection_delimiter, "MaxDepth": 2}}}}},
        "PrefixDelimiter": prefix_delimiter,
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Storage Lens configuration whose PrefixDelimiter differs from its prefix SelectionCriteria
    Delimiter is refused and stores nothing; the same configuration with matching delimiters is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage_lens_basics_metrics_recommendations.html
    """
    s3c = ctx.client("s3control")
    account = ctx.account
    config_id = ctx.unique_name("sim2real-sldelim-")
    prefix_delimiter, selection_delimiter = "-", "_"

    # Registered first: a wrongly accepted document, or the control below, is deleted either way.
    ctx.on_cleanup(_teardown(lambda: s3c.delete_storage_lens_configuration(
        AccountId=account, ConfigId=config_id), "NoSuchConfiguration"))
    code, message = _error(lambda: s3c.put_storage_lens_configuration(
        AccountId=account, ConfigId=config_id,
        StorageLensConfiguration=_document(config_id, prefix_delimiter, selection_delimiter),
        Tags=[{"Key": "sim2real", "Value": CHECK}]))
    want = ("ConflictingPrefixDelimiters",
            "PrefixDelimiter and Delimiter (under PrefixLevel) must have the same value when both "
            f"are defined. PrefixDelimiter: '{prefix_delimiter}', Delimiter: '{selection_delimiter}'.")
    assert (code, message) == want, (
        f"PrefixDelimiter '-' beside a prefix Delimiter '_' answered {(code, message)!r}, "
        f"expected {want!r}"
    )

    absent = _error(lambda: s3c.get_storage_lens_configuration(
        AccountId=account, ConfigId=config_id))
    assert absent == ("NoSuchConfiguration", "The specified configuration does not exist."), (
        f"after the refused put, GetStorageLensConfiguration answered {absent!r}; the refused "
        "document must not have been stored"
    )

    s3c.put_storage_lens_configuration(
        AccountId=account, ConfigId=config_id,
        StorageLensConfiguration=_document(config_id, "_", "_"),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    stored = s3c.get_storage_lens_configuration(
        AccountId=account, ConfigId=config_id)["StorageLensConfiguration"]
    criteria = (stored.get("AccountLevel", {}).get("BucketLevel", {}).get("PrefixLevel", {})
                .get("StorageMetrics", {}).get("SelectionCriteria", {}))
    assert (stored.get("PrefixDelimiter"), criteria.get("Delimiter")) == ("_", "_"), (
        "the matching-delimiter configuration read back delimiters "
        f"{(stored.get('PrefixDelimiter'), criteria.get('Delimiter'))!r}, submitted ('_', '_')"
    )


# ===== helpers =====

def _error(fn):
    """The (code, message) ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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
