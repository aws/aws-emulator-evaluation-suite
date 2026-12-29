"""create-layer-existing-name-conflict-rejected."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import quote

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from behavioral_harness import tags

CHECK = "create-layer-existing-name-conflict-rejected"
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


def _deadline(ctx, cap):
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 60.0))


def _until(ctx, read, done, what, cap=120.0):
    """Re-read until ``done`` holds for the answer; raises with the last answer at the deadline."""
    end = _deadline(ctx, cap)
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > end:
            raise AssertionError(f"{what}: never settled, last answer {answer!r}")
        time.sleep(2)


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
    """A second CreateLayer for a name whose layer resource exists is ResourceConflictException and
    changes neither the layer's description nor its tags; a fresh name is still accepted.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CreateLayer.html
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-behav-lyrdup-")
    sibling = ctx.unique_name("sim2real-behav-lyrsib-")
    path = f"{_LAYERS}/{quote(name)}"

    ctx.on_cleanup(lambda: _delete_layer(ctx, name))
    status, _, made = _signed(ctx, "POST", _LAYERS, {
        "LayerName": name, "Description": "image resizing helpers", "Tags": {"sim2real": CHECK},
    })
    assert status == 202, f"CreateLayer answered {status} with {made!r}, expected 202"
    arn = made.get("LayerArn")
    assert isinstance(arn, str) and re.fullmatch(
        rf"arn:aws[a-zA-Z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:layer:{re.escape(name)}", arn
    ), f"CreateLayer returned LayerArn {arn!r}, not this account's layer {name}"
    _until(ctx, lambda: _signed(ctx, "GET", path),
           lambda a: a[0] == 200 and a[2].get("State") == "Active", "new layer")

    answer = _signed(ctx, "POST", _LAYERS, {
        "LayerName": name, "Description": "a replacement", "Tags": {"sim2real": CHECK, "owner": "late"},
    })
    got = _refusal(answer)
    want = (409, "ResourceConflictException", f"Layer {arn} already exists")
    assert got == want, f"a second CreateLayer for {name} gave {got!r}, expected {want!r}"

    kept = _signed(ctx, "GET", path)[2]
    assert kept.get("Description") == "image resizing helpers", (
        f"the refused create left the description {kept.get('Description')!r}"
    )
    layer_tags = _until(ctx, lambda: lam.list_tags(Resource=arn)["Tags"],
                        lambda a: a == {"sim2real": CHECK}, "tags of the layer")
    assert layer_tags == {"sim2real": CHECK}, f"the refused create left the tags {layer_tags!r}"

    ctx.on_cleanup(lambda: _delete_layer(ctx, sibling))
    status, _, other = _signed(ctx, "POST", _LAYERS, {
        "LayerName": sibling, "Description": "a replacement", "Tags": {"sim2real": CHECK},
    })
    assert status == 202, f"CreateLayer for a fresh name answered {status} with {other!r}"
    assert other.get("Description") == "a replacement", f"the fresh layer reads {other!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
