"""deleted-project-refuses-new-uploads-but-keeps-existing-ones."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-project-refuses-new-uploads-but-keeps-existing-ones"
GROUP = "uploads"
SERVICES = ["devicefarm"]

_PAYLOAD = b"sim2real external data bytes for a project-scoped upload\n" * 4


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"call was expected to be refused but answered {answer!r}")


def _gone_ok(undo, *codes: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _send_bytes(ctx, presigned: str, data: bytes) -> None:
    import requests

    url, extra = ctx.endpoint_route(presigned)
    resp = requests.put(
        url,
        data=data,
        headers={**extra, "Content-Type": "application/octet-stream"},
        verify=ctx.http_verify,
        timeout=30,
    )
    assert resp.status_code == 200, f"PUT to the upload URL answered {resp.status_code}: {resp.text[:300]!r}"


def _settled(df, upload_arn: str, budget_s: float) -> dict:
    """GetUpload until the upload leaves its processing states, within ``budget_s``."""
    stop = time.monotonic() + budget_s
    while True:
        item = df.get_upload(arn=upload_arn)["upload"]
        if item["status"] in ("SUCCEEDED", "FAILED"):
            return item
        if time.monotonic() > stop:
            raise AssertionError(f"upload stayed in {item['status']!r} for {budget_s}s")
        time.sleep(2)


def _project_upload_arns(df, project_arn: str) -> set[str]:
    found: set[str] = set()
    for page in df.get_paginator("list_uploads").paginate(arn=project_arn):
        found.update(u["arn"] for u in page["uploads"])
    return found


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Deleting a project leaves an upload already processed under it readable and listed, while a
    new CreateUpload naming the deleted project is refused; deleting the upload then removes it.
    """
    df = ctx.client("devicefarm")
    project_arn = df.create_project(name=ctx.unique_name("sim2real-behav-df-upl-"))["project"]["arn"]
    ctx.on_cleanup(_gone_ok(lambda: df.delete_project(arn=project_arn), "NotFoundException"))

    file_name = ctx.unique_name("sim2real-data-") + ".bin"
    created = df.create_upload(projectArn=project_arn, name=file_name, type="EXTERNAL_DATA")["upload"]
    upload_arn = created["arn"]
    ctx.on_cleanup(_gone_ok(lambda: df.delete_upload(arn=upload_arn), "NotFoundException"))

    _send_bytes(ctx, created["url"], _PAYLOAD)
    done = _settled(df, upload_arn, min(180.0, ctx.time_left() / 2))
    assert done["status"] == "SUCCEEDED", f"EXTERNAL_DATA upload ended {done['status']!r}: {done!r}"
    assert upload_arn in _project_upload_arns(df, project_arn), "ListUploads on the live project omits the upload"

    df.delete_project(arn=project_arn)
    got = _refusal(lambda: df.get_project(arn=project_arn))
    assert got == ("NotFoundException", f"No project was found for arn {project_arn}"), (
        f"GetProject on the deleted project answered {got!r}"
    )

    kept = df.get_upload(arn=upload_arn)["upload"]
    assert (kept["status"], kept["name"], kept["type"]) == ("SUCCEEDED", file_name, "EXTERNAL_DATA"), (
        f"the upload read back after its project was deleted as {kept!r}"
    )
    assert upload_arn in _project_upload_arns(df, project_arn), (
        "ListUploads on the deleted project no longer lists the upload that outlived it"
    )

    late_name = ctx.unique_name("sim2real-data-late-") + ".bin"
    got = _refusal(lambda: df.create_upload(projectArn=project_arn, name=late_name, type="EXTERNAL_DATA"))
    assert got == ("ArgumentException", f"Invalid Project arn: {project_arn}."), (
        f"CreateUpload naming the deleted project answered {got!r}"
    )
    after = df.get_paginator("list_uploads").paginate(arn=project_arn)
    names = {u["name"] for page in after for u in page["uploads"]}
    assert late_name not in names, "a refused CreateUpload still left an upload under the deleted project"

    df.delete_upload(arn=upload_arn)
    got = _refusal(lambda: df.get_upload(arn=upload_arn))
    assert got == ("NotFoundException", f"No upload found for arn {upload_arn}"), (
        f"GetUpload on the deleted upload answered {got!r}"
    )
    assert upload_arn not in _project_upload_arns(df, project_arn), "ListUploads still lists the deleted upload"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
