"""scribe-stream-malformed-identifiers-rejected."""
from __future__ import annotations

import io
import json
import threading
import uuid
from urllib.parse import urlsplit

from awscrt import auth as crt_auth
from awscrt import http as crt_http
from awscrt import io as crt_io
from botocore.eventstream import EventStreamBuffer
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scribe-stream-malformed-identifiers-rejected"
GROUP = "data-plane"
SERVICES = ["connecthealth"]


def _teardown(undo, *not_found: str):
    """A cleanup where only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _post_stream(ctx, ch, stream_headers: dict) -> dict:
    """Open one SigV4-signed scribe stream over HTTP/2, end its input at once, return the answer."""
    base = ctx.service_url(f"https://streaming.health-agent.{ctx.region}.api.aws")
    parts = urlsplit(base)
    frozen = ch._request_signer._credentials.get_frozen_credentials()
    signing = crt_auth.AwsSigningConfig(
        credentials_provider=crt_auth.AwsCredentialsProvider.new_static(
            frozen.access_key, frozen.secret_key, frozen.token
        ),
        region=ctx.region,
        service="health-agent",
        signed_body_value=crt_auth.AwsSignedBodyValue.STREAMING_AWS4_HMAC_SHA256_EVENTS,
        signed_body_header_type=crt_auth.AwsSignedBodyHeaderType.X_AMZ_CONTENT_SHA_256,
    )

    tls = None
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if parts.scheme == "https":
        opts = crt_io.TlsContextOptions()
        if isinstance(ctx.http_verify, str):
            opts.override_default_trust_store_from_path(None, ctx.http_verify)
        opts.alpn_list = ["h2"]
        tls = crt_io.ClientTlsContext(opts).new_connection_options()
        tls.set_server_name(parts.hostname)
    conn = crt_http.Http2ClientConnection.new(
        host_name=parts.hostname, port=port, tls_connection_options=tls
    ).result(timeout=30)

    answer: dict = {"status": None, "headers": {}, "body": b""}
    finished = threading.Event()

    def on_response(http_stream, status_code, headers, **kwargs):
        answer["status"] = status_code
        answer["headers"] = {k.lower(): v for k, v in headers}

    def on_body(http_stream, chunk, **kwargs):
        answer["body"] += chunk

    hdrs = crt_http.HttpHeaders(list(stream_headers.items()))
    hdrs.set("host", parts.netloc)
    hdrs.set("content-type", "application/vnd.amazon.eventstream")
    request = crt_http.HttpRequest("POST", "/medical-scribe-stream", hdrs)
    crt_auth.aws_sign_request(request, signing).result(timeout=30)
    stream = conn.request(request, on_response=on_response, on_body=on_body, manual_write=True)
    stream.completion_future.add_done_callback(lambda _f: finished.set())
    stream.activate()
    stream.write_data(io.BytesIO(b""), end_stream=True)
    completed = finished.wait(timeout=30)
    conn.close()
    assert completed, f"the scribe stream request did not complete within 30s; saw {answer!r}"
    return answer


def _refusal(answer: dict) -> tuple:
    """(status, code, message) of a refused stream, as an HTTP error or its first exception event."""
    if answer["status"] != 200:
        body = json.loads(answer["body"] or b"{}")
        code = answer["headers"].get("x-amzn-errortype", "").split(":")[0]
        return answer["status"], code, body.get("message")
    events = EventStreamBuffer()
    events.add_data(answer["body"])
    for event in events:
        if event.headers.get(":message-type") == "exception":
            payload = json.loads(event.payload or b"{}")
            return 200, event.headers.get(":exception-type"), payload.get("message")
    raise AssertionError(f"expected the stream to be refused, but it was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A scribe stream whose session, subscription or domain identifier breaks its documented pattern
    is refused by input validation naming that member; well-formed identifiers pass it."""
    ch = ctx.client("connecthealth")
    domain_id = ch.create_domain(name=ctx.unique_name("sim2real-scr-dom-"), tags={"sim2real": CHECK})["domainId"]
    ctx.on_cleanup(_teardown(lambda: ch.delete_domain(domainId=domain_id), "ResourceNotFoundException"))

    stream = {
        "x-amzn-medscribe-session-id": str(uuid.uuid4()),
        "x-amzn-medscribe-domain-id": domain_id,
        "x-amzn-medscribe-subscription-id": "sub-" + uuid.uuid4().hex[:21],
        "x-amzn-medscribe-language-code": "en-US",
        "x-amzn-medscribe-media-encoding": "pcm",
        "x-amzn-medscribe-sample-rate": "16000",
    }
    subscription_id = stream["x-amzn-medscribe-subscription-id"]
    missing = (404, "ResourceNotFoundException", f"Resource not found: subscriptionId with ID {subscription_id} does not exist")
    upper_session = str(uuid.uuid4()).upper()
    got = _refusal(_post_stream(ctx, ch, {**stream, "x-amzn-medscribe-session-id": upper_session}))
    assert got == missing, (
        f"an upper-case UUID session id matches the documented pattern, so the stream should reach "
        f"the subscription lookup; got {got!r}"
    )

    uuid_pattern = ".*[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}.*"
    malformed = {
        "session-id": ("z" * 36, "sessionId", uuid_pattern),
        "subscription-id": ("sub-" + "_" * 21, "subscriptionId", "sub-[a-zA-Z0-9]{21}"),
        "domain-id": (domain_id.upper(), "domainId", "(hai-|dom-)[a-z0-9]+"),
    }
    for header, (value, member, pattern) in malformed.items():
        got = _refusal(_post_stream(ctx, ch, {**stream, f"x-amzn-medscribe-{header}": value}))
        expected = (
            400,
            "ValidationException",
            f"1 validation error detected: Value '{value}' at '{member}' failed to satisfy "
            f"constraint: Member must satisfy regular expression pattern: {pattern}",
        )
        assert got == expected, f"{header} {value!r} should be refused as {expected!r}; got {got!r}"

    state = ch.get_domain(domainId=domain_id)["status"]
    assert state == "ACTIVE", f"the domain named by the refused streams should stay ACTIVE; got {state!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
