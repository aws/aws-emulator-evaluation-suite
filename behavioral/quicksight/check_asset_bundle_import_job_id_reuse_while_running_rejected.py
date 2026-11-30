"""asset-bundle-import-job-id-reuse-while-running-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asset-bundle-import-job-id-reuse-while-running-rejected"
GROUP = "state-machine"
SERVICES = ["quicksight"]

_DONE = ("SUCCESSFUL", "FAILED", "FAILED_ROLLBACK_COMPLETED", "FAILED_ROLLBACK_ERROR")
_RUNNING = ("QUEUED_FOR_IMMEDIATE_EXECUTION", "IN_PROGRESS")
_FIRST_PALETTE = [
    "#0A1F33", "#14365C", "#1E4D85", "#2864AE", "#327BD7", "#4C92E0", "#66A9E9", "#80C0F2",
]
_SECOND_PALETTE = [
    "#3B0A0A", "#5E1414", "#811E1E", "#A42828", "#C73232", "#D14C4C", "#DB6666", "#E58080",
]


def _bundle(theme_id: str, colors: list[str]) -> bytes:
    """A QUICKSIGHT_JSON asset bundle holding one custom theme with the given palette."""
    doc = {
        "resourceType": "theme",
        "themeId": theme_id,
        "name": theme_id,
        "baseThemeId": "MIDNIGHT",
        "configuration": {"dataColorPalette": {"colors": colors}},
        "type": "CUSTOM",
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"theme/{theme_id}.json", json.dumps(doc, separators=(",", ":")))
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _job_settled(qs, account: str, job_id: str, budget_s: float) -> dict:
    """DescribeAssetBundleImportJob once the job reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        job = qs.describe_asset_bundle_import_job(AwsAccountId=account, AssetBundleImportJobId=job_id)
        if job["JobStatus"] in _DONE:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"import job {job_id} still {job['JobStatus']!r} after {budget_s}s")
        time.sleep(2)


def _theme_reaches(qs, account: str, theme_id: str, colors: list[str], version: int, budget_s: float) -> dict:
    """The theme's latest version once it carries ``colors`` at ``version``; raises on timeout."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        try:
            seen = qs.describe_theme(AwsAccountId=account, ThemeId=theme_id)["Theme"]["Version"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if seen and seen["Configuration"]["DataColorPalette"]["Colors"] == colors and seen["VersionNumber"] == version:
            return seen
        if time.monotonic() > deadline:
            got = None if seen is None else (seen["VersionNumber"], seen["Configuration"]["DataColorPalette"]["Colors"])
            raise AssertionError(f"theme never reached version {version} with {colors!r} in {budget_s}s; last read {got!r}")
        time.sleep(2)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _delete_theme(qs, account: str, theme_id: str) -> None:
    try:
        qs.delete_theme(AwsAccountId=account, ThemeId=theme_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "plane:control",
    "requires:quicksight-subscription",
)
def run(ctx) -> None:
    """An asset bundle import job id stays reserved while the job runs: a second start with it
    is refused with ConflictException and its bundle is never applied, and once the first job
    completes the same id starts a new import that is applied."""
    qs = ctx.client("quicksight")
    account = ctx.account
    theme_id = ctx.unique_name("sim2real-abi-theme-")
    job_id = ctx.unique_name("sim2real-abi-job-")
    job_arn = f"arn:aws:quicksight:{ctx.region}:{account}:asset-bundle-import-job/{job_id}"
    tagging = {"Themes": [{"ThemeIds": [theme_id], "Tags": [{"Key": "sim2real", "Value": CHECK}]}]}

    # The import creates the theme; deleting it waits until no job still writes to it.
    ctx.on_cleanup(lambda: _delete_theme(qs, account, theme_id))

    first = qs.start_asset_bundle_import_job(
        AwsAccountId=account,
        AssetBundleImportJobId=job_id,
        AssetBundleImportSource={"Body": _bundle(theme_id, _FIRST_PALETTE)},
        OverrideTags=tagging,
    )
    ctx.on_cleanup(lambda: _job_settled(qs, account, job_id, _budget(ctx, 50.0)))
    assert first["Status"] == 202, f"first start answered HTTP {first['Status']!r}, expected 202"
    assert first["AssetBundleImportJobId"] == job_id, f"first start echoed {first!r}"
    assert first["Arn"] == job_arn, f"first start returned an ARN of shape {first['Arn'].split(':')[:5]!r}"

    # The second start follows the first at once, while the import is still queued or running.
    refused = _refusal(
        lambda: qs.start_asset_bundle_import_job(
            AwsAccountId=account,
            AssetBundleImportJobId=job_id,
            AssetBundleImportSource={"Body": _bundle(theme_id, _SECOND_PALETTE)},
            OverrideTags=tagging,
        )
    )
    # AWS names the running job's current status, one of the two running states.
    expected = {
        ("ConflictException", f"Existing export job (ARN: {job_arn}) running (JobStatus: {s})", 409)
        for s in _RUNNING
    }
    assert refused in expected, f"reusing a running job's id gave {refused!r}, expected one of {expected!r}"

    settled = _job_settled(qs, account, job_id, _budget(ctx, 150.0))
    assert settled["JobStatus"] == "SUCCESSFUL", f"first import ended {settled['JobStatus']!r}: {settled.get('Errors')!r}"
    held = qs.describe_theme(AwsAccountId=account, ThemeId=theme_id)["Theme"]["Version"]
    held_colors = held["Configuration"]["DataColorPalette"]["Colors"]
    assert held_colors == _FIRST_PALETTE, f"theme palette after the first import is {held_colors!r}"
    held_version = held["VersionNumber"]

    again = qs.start_asset_bundle_import_job(
        AwsAccountId=account,
        AssetBundleImportJobId=job_id,
        AssetBundleImportSource={"Body": _bundle(theme_id, _SECOND_PALETTE)},
        OverrideTags=tagging,
    )
    assert again["Status"] == 202, f"restart with the completed job's id answered HTTP {again['Status']!r}"
    assert again["Arn"] == job_arn, "restart with the same id returned a different job ARN"

    # A read of the job may still show the earlier run's status, so the theme proves the apply.
    _theme_reaches(qs, account, theme_id, _SECOND_PALETTE, held_version + 1, _budget(ctx, 150.0))
    resettled = _job_settled(qs, account, job_id, _budget(ctx, 60.0))
    assert resettled["JobStatus"] == "SUCCESSFUL", f"second import ended {resettled['JobStatus']!r}: {resettled.get('Errors')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
