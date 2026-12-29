"""update-layer-description-over-256-characters-rejected."""
from __future__ import annotations

import json
import time
from urllib.parse import quote

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from behavioral_harness import tags

CHECK = "update-layer-description-over-256-characters-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "plane:data",
      "dp:endpoint")
def run(ctx) -> None:
    """UpdateLayer stores a 256-character description and refuses 257 characters with
    ValidationException, leaving the stored description as it was.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_UpdateLayer.html
    """
    name = ctx.unique_name("sim2real-behav-lyrlen-")
    path = f"{_LAYERS}/{quote(name)}"
    at_bound = ("pdf rendering helpers " * 12)[:256]
    past_bound = at_bound + "x"

    ctx.on_cleanup(lambda: _delete_layer(ctx, name))
    status, _, made = _signed(ctx, "POST", _LAYERS, {"LayerName": name, "Tags": {"sim2real": CHECK}})
    assert status == 202, f"CreateLayer answered {status} with {made!r}, expected 202"
    _until(ctx, lambda: _signed(ctx, "GET", path),
           lambda a: a[0] == 200 and a[2].get("State") == "Active", "new layer")

    status, _, longest = _signed(ctx, "PUT", path, {"Description": at_bound})
    assert status == 202, f"UpdateLayer with 256 characters answered {status} with {longest!r}"
    stored = _until(ctx, lambda: _signed(ctx, "GET", path),
                    lambda a: a[0] == 200 and a[2].get("LastUpdateStatus") == "Successful"
                    and a[2].get("Description") == at_bound, "256-character update")[2]
    assert len(stored["Description"]) == 256, f"stored {len(stored['Description'])} characters"

    got = _refusal(_signed(ctx, "PUT", path, {"Description": past_bound}))
    want = (
        400,
        "ValidationException",
        f"1 validation error detected: Value '{past_bound}' at 'description' failed to satisfy "
        "constraint: Member must have length less than or equal to 256",
    )
    assert got == want, f"UpdateLayer with 257 characters gave {got!r}, expected {want!r}"

    after = _signed(ctx, "GET", path)[2]
    assert (after.get("Description"), after.get("LastUpdateStatus")) == (at_bound, "Successful"), (
        f"after the refused update GetLayer reads {after.get('Description')!r} "
        f"with LastUpdateStatus {after.get('LastUpdateStatus')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
