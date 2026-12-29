"""delete-layer-removes-adopted-and-later-versions."""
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

CHECK = "delete-layer-removes-adopted-and-later-versions"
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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """CreateLayer on a name that already has versions adopts them, and DeleteLayer then removes the
    layer with every version, the adopted one and one published after it alike.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CreateLayer.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_DeleteLayer.html
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-behav-lyrcas-")
    path = f"{_LAYERS}/{quote(name)}"

    first = lam.publish_layer_version(LayerName=name, Content={"ZipFile": _package("first")},
                                      CompatibleRuntimes=["python3.13"])
    ctx.on_cleanup(lambda n=first["Version"]: _drop_version(lam, name, n))
    layer_arn = first["LayerArn"]
    assert re.fullmatch(
        rf"arn:aws[a-zA-Z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:layer:{re.escape(name)}",
        layer_arn,
    ), f"PublishLayerVersion returned LayerArn {layer_arn!r}, not this account's layer {name}"

    ctx.on_cleanup(lambda: _delete_layer(ctx, name))
    status, _, made = _signed(ctx, "POST", _LAYERS, {
        "LayerName": name, "Description": "ledger formatting", "Tags": {"sim2real": CHECK},
    })
    assert status == 202, f"CreateLayer over an existing version answered {status} with {made!r}"
    assert made.get("LayerArn") == layer_arn, (
        f"the layer resource took ARN {made.get('LayerArn')!r}, not its versions' {layer_arn!r}"
    )
    _until(ctx, lambda: _signed(ctx, "GET", path),
           lambda a: a[0] == 200 and a[2].get("State") == "Active", "adopting layer")

    second = lam.publish_layer_version(LayerName=name, Content={"ZipFile": _package("second")},
                                       CompatibleRuntimes=["python3.13"])
    ctx.on_cleanup(lambda n=second["Version"]: _drop_version(lam, name, n))
    assert second["Version"] == first["Version"] + 1, (
        f"the version published under the layer resource is {second['Version']!r}, "
        f"expected {first['Version'] + 1}"
    )
    numbers = {first["Version"], second["Version"]}
    listed = {v["Version"] for v in lam.list_layer_versions(LayerName=name)["LayerVersions"]}
    assert listed == numbers, f"before the delete ListLayerVersions read {sorted(listed)!r}"

    status, _, gone = _signed(ctx, "DELETE", path)
    assert status == 202, f"DeleteLayer answered {status} with {gone!r}, expected 202"
    read = _until(ctx, lambda: _signed(ctx, "GET", path),
                  lambda a: a[1] == "ResourceNotFoundException", "deleted layer")
    gone_layer = (404, "ResourceNotFoundException", f"Layer not found: {layer_arn}")
    got = (read[0], read[1], read[2].get("message", read[2].get("Message")))
    assert got == gone_layer, f"GetLayer on the deleted layer gave {got!r}, expected {gone_layer!r}"

    answers = _until(ctx, lambda: {n: _version_answer(lam, name, n) for n in sorted(numbers)},
                     lambda a: all(v[0] != "served" for v in a.values()),
                     "versions of the deleted layer")
    absent = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert answers == {n: absent for n in numbers}, (
        f"GetLayerVersion after DeleteLayer answered {answers!r}, expected {absent!r} for each"
    )
    remaining = _until(ctx, lambda: lam.list_layer_versions(LayerName=name)["LayerVersions"],
                       lambda a: a == [], "version listing of the deleted layer")
    assert remaining == [], f"ListLayerVersions still lists {[v['Version'] for v in remaining]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
