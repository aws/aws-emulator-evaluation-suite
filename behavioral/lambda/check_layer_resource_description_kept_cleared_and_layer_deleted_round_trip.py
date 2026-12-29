"""layer-resource-description-kept-cleared-and-layer-deleted-round-trip."""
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

CHECK = "layer-resource-description-kept-cleared-and-layer-deleted-round-trip"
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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:negative-classes",
      "plane:control", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A layer resource keeps its description when UpdateLayer omits it, clears it on an empty string,
    carries its create-time tags, and once deleted is ResourceNotFoundException to reads and deletes.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_UpdateLayer.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_DeleteLayer.html
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-behav-lyrrt-")
    path = f"{_LAYERS}/{quote(name)}"
    original = "shared date helpers for the billing functions"

    ctx.on_cleanup(lambda: _delete_layer(ctx, name))
    status, _, made = _signed(ctx, "POST", _LAYERS, {
        "LayerName": name, "Description": original, "Tags": {"sim2real": CHECK, "team": "billing"},
    })
    assert status == 202, f"CreateLayer answered {status} with {made!r}, expected 202"
    arn = made.get("LayerArn")
    assert isinstance(arn, str) and re.fullmatch(
        rf"arn:aws[a-zA-Z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:layer:{re.escape(name)}", arn
    ), f"CreateLayer returned LayerArn {arn!r}, not this account's layer {name}"
    assert made.get("State") in ("Pending", "Active"), f"CreateLayer State {made.get('State')!r}"

    active = _until(ctx, lambda: _signed(ctx, "GET", path),
                    lambda a: a[0] == 200 and a[2].get("State") == "Active", "new layer")[2]
    assert (active["LayerName"], active["LayerArn"], active["Description"]) == (name, arn, original), (
        f"GetLayer read {active['LayerName']!r}, {active['LayerArn']!r}, {active['Description']!r}"
    )
    want_tags = {"sim2real": CHECK, "team": "billing"}
    layer_tags = _until(ctx, lambda: lam.list_tags(Resource=arn)["Tags"], lambda a: a == want_tags,
                        "tags of the new layer")
    assert layer_tags == want_tags, f"ListTags on the layer read {layer_tags!r}"

    before = active.get("LastModified")
    assert isinstance(before, str) and before, f"GetLayer LastModified {before!r}"
    status, _, kept = _signed(ctx, "PUT", path, {})
    assert status == 202, f"UpdateLayer without a description answered {status} with {kept!r}"
    # The update is applied once LastModified moves past the create's and the update settles.
    kept = _until(ctx, lambda: _signed(ctx, "GET", path),
                  lambda a: a[0] == 200 and a[2].get("LastModified") != before
                  and a[2].get("LastUpdateStatus") == "Successful",
                  "update without a description")[2]
    assert kept["Description"] == original, (
        f"an update that named no description left {kept['Description']!r}, expected {original!r}"
    )

    status, _, cleared = _signed(ctx, "PUT", path, {"Description": ""})
    assert status == 202, f"UpdateLayer with an empty description answered {status} with {cleared!r}"
    cleared = _until(ctx, lambda: _signed(ctx, "GET", path),
                     lambda a: a[0] == 200 and a[2].get("LastUpdateStatus") == "Successful"
                     and a[2].get("Description") != original, "update to an empty description")[2]
    assert cleared["Description"] == "", f"an empty-string update left {cleared['Description']!r}"
    assert cleared["State"] == "Active", f"the updated layer is {cleared['State']!r}, expected 'Active'"

    status, _, gone = _signed(ctx, "DELETE", path)
    assert status == 202, f"DeleteLayer answered {status} with {gone!r}, expected 202"
    assert gone.get("State") in ("Deleting", "Active"), f"DeleteLayer State {gone.get('State')!r}"
    missing = f"Layer not found: {arn}"
    read = _until(ctx, lambda: _signed(ctx, "GET", path), lambda a: a[1] == "ResourceNotFoundException",
                  "deleted layer")
    assert _refusal(read) == (404, "ResourceNotFoundException", missing), (
        f"GetLayer on the deleted layer gave {_refusal(read)!r}"
    )
    again = _refusal(_signed(ctx, "DELETE", path))
    assert again == (404, "ResourceNotFoundException", missing), f"a second DeleteLayer gave {again!r}"
    renamed = _refusal(_signed(ctx, "PUT", path, {"Description": original}))
    assert renamed == (404, "ResourceNotFoundException", missing), (
        f"UpdateLayer on the deleted layer gave {renamed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
