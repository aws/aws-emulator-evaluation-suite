"""export-job-message-insights-vdm-gate-and-job-id-errors."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-job-message-insights-vdm-gate-and-job-id-errors"
GROUP = "export-job"
SERVICES = ["sesv2"]

_VDM_DEADLINE_S = 90.0
_VDM_INTERVAL_S = 3.0


@tags(
    "axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
    "plane:control", "resource:account-singleton:ses-account",
)
def run(ctx) -> None:
    """With VDM disabled, a MessageInsights CreateExportJob is refused and creates no job, and
    GetExportJob gives malformed and unknown JobIds distinct errors; with VDM enabled the same
    create succeeds and GetExportJob reads back its exact StartDate and EndDate.
    """
    ses = ctx.client("sesv2")
    original_vdm = ses.get_account().get("VdmAttributes", {}).get("VdmEnabled", "DISABLED")
    ctx.on_cleanup(
        lambda: ses.put_account_vdm_attributes(VdmAttributes={"VdmEnabled": original_vdm})
    )
    _set_vdm(ses, "DISABLED")

    source = _message_insights_source()
    destination = {"DataFormat": "JSON"}

    before_ids = _message_insights_job_ids(ses)
    refused = _error(
        lambda: ses.create_export_job(ExportDataSource=source, ExportDestination=destination)
    )
    assert refused == (
        "BadRequestException",
        "To use this feature you must enable Virtual Deliverability Manager",
    ), f"CreateExportJob(MessageInsightsDataSource) with VdmEnabled=DISABLED returned {refused!r}"
    assert _message_insights_job_ids(ses) == before_ids, (
        "the refused CreateExportJob created a MESSAGE_INSIGHTS export job anyway: the "
        "ListExportJobs id set changed from the pre-refusal snapshot"
    )

    malformed = _error(lambda: ses.get_export_job(JobId="not-a-valid-job-id"))
    assert malformed == ("BadRequestException", "Invalid JobId"), (
        f"GetExportJob with a syntactically malformed JobId returned {malformed!r}"
    )

    unknown_job_id = "3f6c2a9e-8b41-4d7a-9e25-c0d17b4a6f58"
    unknown = _error(lambda: ses.get_export_job(JobId=unknown_job_id))
    assert unknown == ("NotFoundException", f"Job ID: <{unknown_job_id}> not found"), (
        f"GetExportJob with a well-formed but unknown JobId returned {unknown!r}"
    )

    _set_vdm(ses, "ENABLED")

    created = ses.create_export_job(ExportDataSource=source, ExportDestination=destination)
    job_id = created["JobId"]
    ctx.on_cleanup(lambda: _cancel_tolerating_terminal(ses, job_id))

    got = ses.get_export_job(JobId=job_id)
    assert got["JobId"] == job_id, f"GetExportJob returned JobId {got['JobId']!r}, not {job_id!r}"
    assert got["ExportSourceType"] == "MESSAGE_INSIGHTS", (
        f"a job created from a MessageInsightsDataSource reports ExportSourceType "
        f"{got.get('ExportSourceType')!r}"
    )
    submitted = source["MessageInsightsDataSource"]
    read_back = got["ExportDataSource"].get("MessageInsightsDataSource") or {}
    assert (read_back.get("StartDate"), read_back.get("EndDate")) == (
        submitted["StartDate"], submitted["EndDate"],
    ), (
        f"the readback of job {job_id} reports MessageInsightsDataSource "
        f"StartDate/EndDate {read_back.get('StartDate')!r}/{read_back.get('EndDate')!r}, not the "
        f"submitted {submitted['StartDate']!r}/{submitted['EndDate']!r}"
    )
    assert got["ExportDestination"]["DataFormat"] == "JSON", (
        f"the readback's ExportDestination.DataFormat is "
        f"{got['ExportDestination'].get('DataFormat')!r}, not 'JSON'"
    )


def _message_insights_source() -> dict:
    end = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    start = end - timedelta(days=1)
    return {"MessageInsightsDataSource": {"StartDate": start, "EndDate": end}}


def _set_vdm(ses, target: str) -> None:
    ses.put_account_vdm_attributes(VdmAttributes={"VdmEnabled": target})
    deadline = time.monotonic() + _VDM_DEADLINE_S
    observed = None
    while time.monotonic() < deadline:
        observed = ses.get_account()["VdmAttributes"].get("VdmEnabled")
        if observed == target:
            return
        time.sleep(_VDM_INTERVAL_S)
    raise AssertionError(
        f"GetAccount never reported VdmEnabled={target!r} within {_VDM_DEADLINE_S}s of "
        f"PutAccountVdmAttributes (last={observed!r})"
    )


def _message_insights_job_ids(ses) -> set[str]:
    ids: set[str] = set()
    token = None
    while True:
        kwargs = {"ExportSourceType": "MESSAGE_INSIGHTS"}
        if token:
            kwargs["NextToken"] = token
        page = ses.list_export_jobs(**kwargs)
        ids.update(job["JobId"] for job in page.get("ExportJobs", []))
        token = page.get("NextToken")
        if not token:
            return ids


def _cancel_tolerating_terminal(ses, job_id: str) -> None:
    """Cancel ``job_id``, tolerating only the exact refusal a terminal job gives."""
    try:
        ses.cancel_export_job(JobId=job_id)
    except ClientError as exc:
        error = exc.response.get("Error", {})
        status = ses.get_export_job(JobId=job_id).get("JobStatus")
        if error.get("Code") == "BadRequestException" and error.get("Message") == (
            f"Cannot cancel an export job that has a <{status}> status."
        ):
            return
        raise


def _error(fn) -> tuple[str, str]:
    """Call fn() and return its (Error.Code, Error.Message); an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
