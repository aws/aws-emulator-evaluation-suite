"""update-upload-edit-content-reprocesses-test-spec."""
from __future__ import annotations

import re
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-upload-edit-content-reprocesses-test-spec"
GROUP = "upload-processing"
SERVICES = ["devicefarm"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_SPEC_ONE = b"version: 0.1\nphases:\n  test:\n    commands:\n      - echo first\n"
_SPEC_TWO = b"version: 0.1\nphases:\n  test:\n    commands:\n      - echo second\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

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
    raise AssertionError(f"expected the request to be refused, but it returned {result!r}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _put(ctx, published: str, body: bytes, content_type: str) -> None:
    req = urllib.request.Request(
        ctx.endpoint_url(published), data=body, method="PUT",
        headers={"Content-Type": content_type},
    )
    with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as r:
        assert r.status == 200, f"the upload PUT answered {r.status}"


def _settled(df, arn: str) -> dict:
    """Poll GetUpload until the upload reaches SUCCEEDED or FAILED."""
    deadline, pause = time.monotonic() + 120, 1.0
    while True:
        upload = df.get_upload(arn=arn)["upload"]
        if upload["status"] in ("SUCCEEDED", "FAILED"):
            return upload
        assert time.monotonic() < deadline, f"upload still {upload['status']!r} after 120 s"
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _assert_url(url, what: str) -> None:
    assert isinstance(url, str) and re.fullmatch(r"https://[^/\s]+/\S+", url), (
        f"{what} carries no https upload URL: {type(url).__name__}"
    )


def _served_until(ctx, df, arn: str, want: bytes) -> dict:
    """Poll until the upload SUCCEEDED and serves ``want``; FAILED or the deadline fails."""
    deadline, pause = time.monotonic() + 120, 1.0
    while True:
        upload = df.get_upload(arn=arn)["upload"]
        assert upload["status"] != "FAILED", f"the edited spec ended {upload!r}"
        body = None
        if upload["status"] == "SUCCEEDED":
            _assert_url(upload.get("url"), "GetUpload")
            body = _get(ctx, upload["url"])
            if body == want:
                return upload
        assert time.monotonic() < deadline, (
            f"after 120 s the upload is {upload['status']!r} and serves {body!r}, not {want!r}"
        )
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _get(ctx, published: str) -> bytes:
    req = urllib.request.Request(ctx.endpoint_url(published), method="GET")
    with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as r:
        assert r.status == 200, f"the upload GET answered {r.status}"
        return r.read()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """UpdateUpload with editContent reopens a processed test spec: the YAML PUT next is processed
    to SUCCEEDED under the new name and served back, while an EXTERNAL_DATA upload is refused.

    Reference: https://docs.aws.amazon.com/devicefarm/latest/APIReference/API_UpdateUpload.html
    """
    df = ctx.client("devicefarm")
    project = df.create_project(name=ctx.unique_name("sim2real-spec-proj-"))["project"]["arn"]
    ctx.on_cleanup(_teardown(lambda: df.delete_project(arn=project), "NotFoundException"))
    region, account = re.escape(ctx.region), ctx.account
    project_shape = rf"arn:aws[a-z-]*:devicefarm:{region}:{account}:project:{_UUID}"
    assert re.fullmatch(project_shape, project), f"CreateProject answered the arn {project!r}"

    yaml_type = "application/x-yaml"
    created = df.create_upload(
        projectArn=project, name=ctx.unique_name("sim2real-spec-") + ".yml",
        type="APPIUM_PYTHON_TEST_SPEC", contentType=yaml_type,
    )["upload"]
    ctx.on_cleanup(_teardown(lambda: df.delete_upload(arn=created["arn"]), "NotFoundException"))
    upload_shape = (
        rf"arn:aws[a-z-]*:devicefarm:{region}:{account}:upload:"
        rf"{re.escape(project.rsplit(':', 1)[1])}/{_UUID}"
    )
    assert re.fullmatch(upload_shape, created["arn"]), (
        f"CreateUpload answered an arn of shape {created['arn']!r}"
    )
    _assert_url(created.get("url"), "CreateUpload")
    _put(ctx, created["url"], _SPEC_ONE, yaml_type)
    first = _settled(df, created["arn"])
    assert first["status"] == "SUCCEEDED", f"the first spec ended {first!r}"
    _assert_url(first.get("url"), "GetUpload")
    assert _get(ctx, first["url"]) == _SPEC_ONE, "the processed spec does not hold the first YAML"

    renamed = ctx.unique_name("sim2real-spec-edited-") + ".yml"
    updated = df.update_upload(
        arn=created["arn"], name=renamed, contentType=yaml_type, editContent=True
    )["upload"]
    assert updated["arn"] == created["arn"], "UpdateUpload answered with a different upload"
    _assert_url(updated.get("url"), "UpdateUpload")
    _put(ctx, updated["url"], _SPEC_TWO, yaml_type)
    second = _served_until(ctx, df, created["arn"], _SPEC_TWO)
    assert second["name"] == renamed, f"GetUpload names the upload {second['name']!r}"

    listed = {
        u["arn"]: u["name"]
        for page in df.get_paginator("list_uploads").paginate(arn=project)
        for u in page["uploads"]
    }
    own = listed.get(created["arn"])
    assert own == renamed, f"ListUploads names the upload {own!r}, expected {renamed!r}"

    data_name = ctx.unique_name("sim2real-spec-data-") + ".dat"
    data = df.create_upload(projectArn=project, name=data_name, type="EXTERNAL_DATA")["upload"]
    ctx.on_cleanup(_teardown(lambda: df.delete_upload(arn=data["arn"]), "NotFoundException"))
    assert re.fullmatch(upload_shape, data["arn"]), (
        f"CreateUpload answered an arn of shape {data['arn']!r}"
    )
    refused = _refusal(lambda: df.update_upload(
        arn=data["arn"], name=renamed, contentType=yaml_type, editContent=True
    ))
    assert refused == (
        "ArgumentException", "Update upload is not allowed for EXTERNAL_DATA upload types"
    ), f"editing an EXTERNAL_DATA upload gave {refused!r}"
    kept = df.get_upload(arn=data["arn"])["upload"]["name"]
    assert kept == data_name, f"the refused update still renamed the upload to {kept!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
