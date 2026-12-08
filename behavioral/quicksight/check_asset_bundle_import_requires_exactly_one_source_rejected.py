"""asset-bundle-import-requires-exactly-one-source-rejected."""
from __future__ import annotations

import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asset-bundle-import-requires-exactly-one-source-rejected"
GROUP = "asset-bundles"
SERVICES = ["quicksight"]

_NEITHER = (
    "Both AssetBundleInputSource.S3Uri and AssetBundleInputSource.Body are null in the request"
    " - one or the other must be set"
)
_BOTH = (
    "Both AssetBundleInputSource.S3Uri and AssetBundleInputSource.Body are present in the request"
    " - only one should be set"
)


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """``cap_s`` cut to the time left less ``reserve_s``, at least 5 s; ``cap_s`` when unbounded."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - reserve_s))


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_job(read, key: str, budget_s: float) -> dict:
    """Poll ``read()`` until ``key`` is SUCCESSFUL or FAILED; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        job = read()
        if job[key] in ("SUCCESSFUL", "FAILED"):
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {job[key]!r} after {budget_s:.0f}s")
        time.sleep(2)


def _theme_missing(qs, account: str, theme_id: str) -> str:
    """The error code DescribeTheme answers for ``theme_id``; raises if the theme exists."""
    code, _ = _refusal(lambda: qs.describe_theme(AwsAccountId=account, ThemeId=theme_id))
    return code


@tags("dp:endpoint", "plane:data", 
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "dp:api",
)
def run(ctx) -> None:
    """An asset bundle import names exactly one source: no source, or both Body and S3Uri, is
    refused with InvalidParameterValueException and starts no job, while the same request with
    only the exported bundle's Body imports the theme under the override prefix.
    """
    qs = ctx.client("quicksight")
    account = ctx.account
    _ensure_quicksight_subscribed(ctx, qs, account)
    theme_id = ctx.unique_name("sim2real-behav-qs-theme-")
    prefix = ctx.unique_name("sim2real-behav-qs-imp-") + "-"
    imported_id = prefix + theme_id

    created = qs.create_theme(
        AwsAccountId=account,
        ThemeId=theme_id,
        Name=theme_id,
        BaseThemeId="MIDNIGHT",
        Configuration={"UIColorPalette": {"PrimaryForeground": "#1A2B3C"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: qs.delete_theme(AwsAccountId=account, ThemeId=theme_id),
            "ResourceNotFoundException",
        )
    )

    export_id = ctx.unique_name("sim2real-behav-qs-exp-")
    qs.start_asset_bundle_export_job(
        AwsAccountId=account,
        AssetBundleExportJobId=export_id,
        ResourceArns=[created["Arn"]],
        IncludeAllDependencies=False,
        ExportFormat="QUICKSIGHT_JSON",
    )
    exported = _wait_job(
        lambda: qs.describe_asset_bundle_export_job(
            AwsAccountId=account, AssetBundleExportJobId=export_id
        ),
        "JobStatus",
        _budget(ctx, 300.0, 120),
    )
    assert exported["JobStatus"] == "SUCCESSFUL", (
        f"exporting the theme ended {exported['JobStatus']!r}: {exported.get('Errors')!r}"
    )
    with urllib.request.urlopen(
        urllib.request.Request(ctx.endpoint_url(exported["DownloadUrl"])),
        timeout=60,
        context=None if ctx.http_verify is True else _ssl_context(ctx.http_verify),
    ) as resp:
        bundle = resp.read()
    assert bundle[:2] == b"PK", f"the exported bundle is not a zip archive: {bundle[:16]!r}"

    overrides = {"ResourceIdOverrideConfiguration": {"PrefixForAllResources": prefix}}
    neither_id = ctx.unique_name("sim2real-behav-qs-none-")
    got = _refusal(
        lambda: qs.start_asset_bundle_import_job(
            AwsAccountId=account,
            AssetBundleImportJobId=neither_id,
            AssetBundleImportSource={},
            OverrideParameters=overrides,
            FailureAction="ROLLBACK",
        )
    )
    assert got == ("InvalidParameterValueException", _NEITHER), (
        f"an import with no source was refused with {got!r}"
    )

    both_id = ctx.unique_name("sim2real-behav-qs-both-")
    got = _refusal(
        lambda: qs.start_asset_bundle_import_job(
            AwsAccountId=account,
            AssetBundleImportJobId=both_id,
            AssetBundleImportSource={
                "Body": bundle,
                "S3Uri": "s3://amzn-s3-demo-bucket/bundle.zip",
            },
            OverrideParameters=overrides,
            FailureAction="ROLLBACK",
        )
    )
    assert got == ("InvalidParameterValueException", _BOTH), (
        f"an import with both Body and S3Uri was refused with {got!r}"
    )

    for refused in (neither_id, both_id):
        code, _ = _refusal(
            lambda jid=refused: qs.describe_asset_bundle_import_job(
                AwsAccountId=account, AssetBundleImportJobId=jid
            )
        )
        assert code == "ResourceNotFoundException", (
            f"a refused import left a readable job record; DescribeAssetBundleImportJob gave {code!r}"
        )
    code = _theme_missing(qs, account, imported_id)
    assert code == "ResourceNotFoundException", (
        f"the prefixed theme was readable before any accepted import: {code!r}"
    )

    import_id = ctx.unique_name("sim2real-behav-qs-ok-")
    ctx.on_cleanup(
        _teardown(
            lambda: qs.delete_theme(AwsAccountId=account, ThemeId=imported_id),
            "ResourceNotFoundException",
        )
    )
    qs.start_asset_bundle_import_job(
        AwsAccountId=account,
        AssetBundleImportJobId=import_id,
        AssetBundleImportSource={"Body": bundle},
        OverrideParameters=overrides,
        FailureAction="ROLLBACK",
    )
    imported = _wait_job(
        lambda: qs.describe_asset_bundle_import_job(
            AwsAccountId=account, AssetBundleImportJobId=import_id
        ),
        "JobStatus",
        _budget(ctx, 300.0, 60),
    )
    assert imported["JobStatus"] == "SUCCESSFUL", (
        f"importing the exported bundle ended {imported['JobStatus']!r}: {imported.get('Errors')!r}"
    )

    theme = qs.describe_theme(AwsAccountId=account, ThemeId=imported_id)["Theme"]
    assert theme["ThemeId"] == imported_id, (
        f"the imported theme carries id {theme['ThemeId']!r}, expected the prefixed id"
    )
    assert theme["Name"] == theme_id, (
        f"the imported theme is named {theme['Name']!r}, expected the exported theme's name"
    )
    palette = theme["Version"]["Configuration"]["UIColorPalette"]
    assert palette.get("PrimaryForeground") == "#1A2B3C", (
        f"the imported theme's PrimaryForeground is {palette.get('PrimaryForeground')!r}"
    )


def _ssl_context(verify):
    """An SSL context for ``verify``: a trust bundle path, or no verification when False."""
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context(cafile=verify)


def _ensure_quicksight_subscribed(ctx, qs, account_id) -> None:
    """Subscribe the account to QuickSight when it has none, cancelling that subscription after."""
    # A subscription the account already has is used as is and never cancelled. One this check
    # creates (ENTERPRISE, IAM_ONLY) gets a teardown right after its create; LIFO order runs it
    # after every other teardown, since cancelling deletes all of the account's QuickSight assets.
    # A cancelled subscription's name stays taken for minutes, so each run subscribes under a name
    # of its own, and a create refused because the name is not available is retried with backoff.
    import time

    from botocore.exceptions import ClientError

    status = _quicksight_subscription_status(qs, account_id)
    if status in ("ACCOUNT_CREATED", "ENABLED"):
        return
    if status == "UNSUBSCRIBE_IN_PROGRESS":
        _wait_quicksight_subscription(ctx, qs, account_id, (None, "UNSUBSCRIBED"), 600.0)

    name = ctx.unique_name(f"sim2real-behav-qs-{account_id}-")
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(0.0, min(600.0, left / 3)))
    delay = 2.0
    while True:
        try:
            qs.create_account_subscription(
                AwsAccountId=account_id,
                AccountName=name,
                NotificationEmail="sim2real-probe@example.com",
                AuthenticationMethod="IAM_ONLY",
                Edition="ENTERPRISE",
            )
            break
        except ClientError as e:
            err = e.response["Error"]
            if err["Code"] != "ResourceExistsException":
                raise
            if "name is not available" not in (err.get("Message") or ""):
                # Another subscription exists now; it is not this check's to cancel.
                _wait_quicksight_subscription(
                    ctx, qs, account_id, ("ACCOUNT_CREATED", "ENABLED"), 300.0
                )
                return
            if time.monotonic() + delay > deadline:
                raise AssertionError(f"quicksight account name {name!r} stayed unavailable: {err}")
            time.sleep(delay)
            delay = min(delay * 2, 30.0)
    ctx.on_cleanup(lambda: _cancel_quicksight_subscription(ctx, qs, account_id))

    status = _wait_quicksight_subscription(
        ctx, qs, account_id, ("ACCOUNT_CREATED", "ENABLED", "ACCOUNT_CREATION_FAILED"), 300.0
    )
    if status == "ACCOUNT_CREATION_FAILED":
        raise AssertionError("quicksight account subscription failed: ACCOUNT_CREATION_FAILED")


def _quicksight_subscription_status(qs, account_id):
    """The account's QuickSight subscription status, or None when it has never subscribed."""
    from botocore.exceptions import ClientError

    try:
        info = qs.describe_account_subscription(AwsAccountId=account_id)["AccountInfo"]
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return None
    return info.get("AccountSubscriptionStatus")


def _wait_quicksight_subscription(ctx, qs, account_id, done, timeout_s):
    """Poll until the subscription status is one of ``done``, bounded by the run's budget."""
    # In a teardown ctx.time_left() counts down the teardown's own budget, which the runner starts
    # when teardowns begin, so the cancellation's wait is not cut short by the check body's time.
    import time

    left = ctx.time_left()
    deadline = time.monotonic() + (timeout_s if left is None else min(timeout_s, left))
    status = _quicksight_subscription_status(qs, account_id)
    while status not in done:
        if time.monotonic() >= deadline:
            raise AssertionError(f"quicksight account subscription still {status}")
        time.sleep(2)
        status = _quicksight_subscription_status(qs, account_id)
    return status


def _cancel_quicksight_subscription(ctx, qs, account_id) -> None:
    """Cancel the subscription this check created and wait until the account is UNSUBSCRIBED."""
    # The delete is refused while termination protection is on, so it is turned off first.
    gone = (None, "UNSUBSCRIBED")
    live = ("ACCOUNT_CREATED", "ENABLED")
    settled = (*gone, *live, "ACCOUNT_CREATION_FAILED", "UNSUBSCRIBE_IN_PROGRESS")
    status = _wait_quicksight_subscription(ctx, qs, account_id, settled, 300.0)
    if status in gone:
        return
    if status in live:
        qs.update_account_settings(
            AwsAccountId=account_id, DefaultNamespace="default", TerminationProtectionEnabled=False
        )
    if status != "UNSUBSCRIBE_IN_PROGRESS":
        # A subscription whose creation failed is deleted too, so no record of it stays behind.
        qs.delete_account_subscription(AwsAccountId=account_id)
    _wait_quicksight_subscription(ctx, qs, account_id, gone, 600.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
