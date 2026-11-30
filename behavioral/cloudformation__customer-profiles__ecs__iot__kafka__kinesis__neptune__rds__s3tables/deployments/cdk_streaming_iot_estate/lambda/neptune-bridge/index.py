"""A bridge into the graph database's private VPC, dispatched on the event's `action`.

Callers outside the VPC invoke it with RequestResponse; it signs every request with SigV4 from the
function's role and answers {ok: False, error: <text>} instead of raising.
"""
import json
import logging
import os
import time
import urllib.error
import urllib.request

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)
NEPTUNE_ENDPOINT = os.environ["NEPTUNE_ENDPOINT"]
NEPTUNE_PORT = os.environ.get("NEPTUNE_PORT", "8182")
REGION = os.environ.get("AWS_REGION", "us-east-1")

# Short timeouts and one attempt, so a server that does not answer surfaces as an error rather
# than as the function's own timeout.
_NEPT_CFG = Config(connect_timeout=10, read_timeout=15, retries={"max_attempts": 1})
_client = None


def _neptunedata():
    global _client
    if _client is None:
        _client = boto3.client(
            "neptunedata",
            endpoint_url=f"https://{NEPTUNE_ENDPOINT}:{NEPTUNE_PORT}",
            config=_NEPT_CFG,
        )
    return _client


def _signed_request(method, path, body, timeout=25):
    """Send a SigV4-signed request to the database and return the raw HTTP outcome."""
    session = boto3.Session(region_name=REGION)
    creds = session.get_credentials().get_frozen_credentials()
    body_bytes = json.dumps(body).encode("utf-8") if body is not None else b""
    url = f"https://{NEPTUNE_ENDPOINT}:{NEPTUNE_PORT}{path}"
    headers = {"Host": f"{NEPTUNE_ENDPOINT}:{NEPTUNE_PORT}"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = AWSRequest(method=method, url=url, data=body_bytes, headers=headers)
    SigV4Auth(creds, "neptune-db", REGION).add_auth(req)
    LOG.info("signed_req method=%s url=%s body=%s", method, url, body)
    urlreq = urllib.request.Request(url, data=body_bytes if body_bytes else None, method=method)
    for k, v in req.headers.items():
        urlreq.add_header(k, v)
    t0 = time.time()
    try:
        with urllib.request.urlopen(urlreq, timeout=timeout) as resp:
            return {"ok": True, "http_status": resp.status, "elapsed_s": time.time() - t0,
                    "body": resp.read().decode("utf-8", errors="replace")}
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", errors="replace") if hasattr(e, "read") else ""
        return {"ok": False, "http_status": e.code, "elapsed_s": time.time() - t0, "body": text,
                "error": str(e)}
    except TimeoutError:
        return {"ok": False, "error": f"socket_timeout after {time.time() - t0:.1f}s"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__}: {e}", "elapsed_s": time.time() - t0}


def _unwrap_int(d):
    """Walk a Gremlin response (list, wrapped list or GraphSON @value) down to one int."""
    if isinstance(d, dict):
        v = d.get("@value")
        return _unwrap_int(v) if v is not None else 0
    if isinstance(d, list):
        return _unwrap_int(d[0]) if d else 0
    if isinstance(d, int):
        return d
    try:
        return int(d)
    except (TypeError, ValueError):
        return 0


def handler(event, context):
    """Run one action against the database; every failure is a structured answer."""
    try:
        a = event.get("action")
        if a == "engine_status":
            return {"ok": True, "result": _neptunedata().get_engine_status()}
        if a == "vertex_count":
            r = _neptunedata().execute_gremlin_query(gremlinQuery="g.V().count()")
            return {"ok": True, "count": _unwrap_int(r.get("result", {}).get("data"))}
        if a == "edge_count":
            r = _neptunedata().execute_gremlin_query(gremlinQuery="g.E().count()")
            return {"ok": True, "count": _unwrap_int(r.get("result", {}).get("data"))}
        if a == "shortest_path":
            f = event.get("from")
            t = event.get("to")
            if not f or not t:
                return {"ok": False, "error": "shortest_path requires from + to"}
            q = (f"g.V().has('name','{f}').repeat(both().simplePath())"
                 f".until(has('name','{t}').or().loops().is(6))"
                 f".has('name','{t}').path().limit(1).count(local)")
            r = _neptunedata().execute_gremlin_query(gremlinQuery=q)
            d = r.get("result", {}).get("data")
            if d is None:
                return {"ok": True, "path_length": None}
            n = _unwrap_int(d)
            return {"ok": True, "path_length": (n - 1) if n > 0 else None}
        if a == "raw":
            return _signed_request(event.get("method", "GET"), event["path"], event.get("body"),
                                   int(event.get("timeout", 25)))
        if a == "start_loader":
            # The REST body names the bucket region `region` and takes failOnError as TRUE/FALSE.
            src = event.get("source")
            role = event.get("iam_role_arn")
            if not src or not role:
                return {"ok": False, "error": "start_loader requires source + iam_role_arn"}
            payload = {
                "source": src,
                "format": event.get("format", "csv"),
                "iamRoleArn": role,
                "mode": event.get("mode", "AUTO"),
                "failOnError": str(bool(event.get("fail_on_error", True))).upper(),
                "parallelism": event.get("parallelism", "OVERSUBSCRIBE"),
            }
            if event.get("include_region", True):
                payload["region"] = event.get("s3_bucket_region", REGION)
            return _signed_request("POST", "/loader", payload, int(event.get("raw_timeout", 25)))
        if a == "loader_status":
            lid = event.get("load_id")
            if not lid:
                return {"ok": False, "error": "loader_status requires load_id"}
            return {"ok": True, "result": _neptunedata().get_loader_job_status(loadId=lid)}
        if a == "list_loader_jobs":
            return {"ok": True, "result": _neptunedata().list_loader_jobs()}
        if a == "reset_data":
            r = _neptunedata().execute_gremlin_query(gremlinQuery="g.V().drop()")
            return {"ok": True, "result": str(r)}
        return {"ok": False, "error": f"unknown action: {a}"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
