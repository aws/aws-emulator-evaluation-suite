"""layer-name-with-only-versions-get-and-delete-layer-not-found-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from urllib.parse import quote

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-name-with-only-versions-get-and-delete-layer-not-found-rejected"
GROUP = "layers"
SERVICES = ["lambda"]

_LAYERS = "/2018-10-31/layers"


def _signed(ctx, method, path, body=None):
    """One SigV4-signed Lambda REST call: (status, error code or None, decoded JSON body)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    base = ctx.service_url(f"https://lambda.{ctx.region}.amazonaws.com")
    data = None if body is None else json.dumps(body).encode()
    headers = {} if data is None else {"Content-Type": "application/json"}
    req = AWSRequest(method=method, url=base.rstrip("/") + path, data=data, headers=headers)
    SigV4Auth(creds, "lambda", ctx.region).add_auth(req)
    for attempt in range(5):
        resp = requests.request(method, req.url, data=data, headers=dict(req.headers.items()),
                                verify=ctx.http_verify, timeout=30)
        # A per-caller rate refusal is retried with backoff; no server error is retried.
        if resp.status_code != 429 or attempt == 4:
            break
        time.sleep(2 ** attempt)
        req = AWSRequest(method=method, url=req.url, data=data, headers=headers)
        SigV4Auth(creds, "lambda", ctx.region).add_auth(req)
    kind = resp.headers.get("x-amzn-ErrorType")
    code = kind.split(":", 1)[0] if kind else None
    return resp.status_code, code, (resp.json() if resp.content else {})


def _refusal(answer):
    """(status, code, message) of a refused call; an accepted one raises with what came back."""
    status, code, doc = answer
    if status < 400:
        raise AssertionError(f"expected a refusal, got {status} with {doc!r}")
    return status, code, doc.get("message", doc.get("Message"))


def _package(marker):
    """A zip holding one Python module under python/, the layout a Python runtime imports from."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("python/ledger_fmt.py", f"MARK = {marker!r}\n")
    return buf.getvalue()


def _until(ctx, read, done, what, cap=240.0):
    """Re-read until ``done`` holds for the answer; raises with the last answer at the deadline."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    end = time.monotonic() + max(5.0, min(cap, left - 60.0))
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > end:
            raise AssertionError(f"{what}: never settled, last answer {answer!r}")
        time.sleep(2)


def _version_answer(lam, name, number):
    """``("served", version)`` while GetLayerVersion reads the version, else its (code, message)."""
    try:
        got = lam.get_layer_version(LayerName=name, VersionNumber=number)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return "served", got["Version"]


def _drop_version(lam, name, number):
    try:
        lam.delete_layer_version(LayerName=name, VersionNumber=number)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_layer(ctx, name):
    """Delete the layer resource and wait until a read no longer finds it."""
    status, code, doc = _signed(ctx, "DELETE", f"{_LAYERS}/{quote(name)}")
    if status != 202 and code != "ResourceNotFoundException":
        raise AssertionError(f"DeleteLayer {name}: {status} {code} {doc!r}")
    _until(ctx, lambda: _signed(ctx, "GET", f"{_LAYERS}/{quote(name)}"),
           lambda a: a[1] == "ResourceNotFoundException", f"layer {name} after delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A name holding layer versions but no layer resource is ResourceNotFoundException to GetLayer and
    DeleteLayer, the versions survive the refused delete, and CreateLayer then makes both calls work.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetLayer.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_DeleteLayer.html
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-behav-lyronly-")
    path = f"{_LAYERS}/{quote(name)}"

    version = lam.publish_layer_version(LayerName=name, Content={"ZipFile": _package("only")},
                                        CompatibleRuntimes=["python3.13"])
    ctx.on_cleanup(lambda n=version["Version"]: _drop_version(lam, name, n))
    layer_arn = version["LayerArn"]
    assert re.fullmatch(
        rf"arn:aws[a-zA-Z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:layer:{re.escape(name)}",
        layer_arn,
    ), f"PublishLayerVersion returned LayerArn {layer_arn!r}, not this account's layer {name}"
    readable = lam.get_layer_version(LayerName=name, VersionNumber=version["Version"])
    assert readable["Version"] == version["Version"], f"GetLayerVersion read {readable['Version']!r}"

    missing = (404, "ResourceNotFoundException", f"Layer not found: {layer_arn}")
    got = _refusal(_signed(ctx, "GET", path))
    assert got == missing, f"GetLayer on a name with only versions gave {got!r}, expected {missing!r}"
    got = _refusal(_signed(ctx, "DELETE", path))
    assert got == missing, f"DeleteLayer on a name with only versions gave {got!r}, expected {missing!r}"

    listed = _until(ctx, lambda: [v["Version"] for v in lam.list_layer_versions(
        LayerName=name)["LayerVersions"]], lambda a: a == [version["Version"]], "version listing")
    assert listed == [version["Version"]], f"after the refused delete ListLayerVersions read {listed!r}"
    survived = _version_answer(lam, name, version["Version"])
    assert survived == ("served", version["Version"]), (
        f"after the refused DeleteLayer GetLayerVersion answered {survived!r}"
    )

    ctx.on_cleanup(lambda: _delete_layer(ctx, name))
    status, _, made = _signed(ctx, "POST", _LAYERS, {"LayerName": name, "Tags": {"sim2real": CHECK}})
    assert status == 202, f"CreateLayer over the versions answered {status} with {made!r}"
    active = _until(ctx, lambda: _signed(ctx, "GET", path),
                    lambda a: a[0] == 200 and a[2].get("State") == "Active", "adopting layer")[2]
    assert (active["LayerName"], active["LayerArn"]) == (name, layer_arn), (
        f"GetLayer now reads {active['LayerName']!r} {active['LayerArn']!r}"
    )
    status, _, gone = _signed(ctx, "DELETE", path)
    assert status == 202, f"DeleteLayer on the created layer answered {status} with {gone!r}"
    read = _until(ctx, lambda: _signed(ctx, "GET", path),
                  lambda a: a[1] == "ResourceNotFoundException", "deleted layer")
    assert _refusal(read) == missing, f"GetLayer on the deleted layer gave {_refusal(read)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
