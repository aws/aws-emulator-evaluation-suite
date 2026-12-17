"""The wire caller: botocore builds, signs and sends each step to the emulator endpoint.

Region binding and signing, region availability, and minting after the step's own diff.

The engine reads models from one process-wide session and builds clients from another.
"""

import base64
import hashlib
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import botocore.httpsession
import botocore.session
import cbor2
import pytest
from awscrt import checksums as crt_checksums
from botocore.awsrequest import AWSResponse
from botocore.credentials import Credentials

from fidelity_tests_runner.botocore_sessions import CLIENTS, MODELS, SharedSession
from fidelity_tests_runner.wire import caller as caller_module
from fidelity_tests_runner.wire import paginate
from fidelity_tests_runner.wire.caller import (
    TRANSPORT_RETRY_WAITS,
    BotocoreCaller,
    RefusedRequest,
    StepResponse,
    _endpoint_params,
    _region_is_available,
    _uri_matches,
    addressed_region,
    assert_region_is_a_region,
    botocore_service,
    effective_region,
)
from fidelity_tests_runner.wire.replay import _fixture_region, _run_step, replay_fixture

EMULATOR = "http://localhost:4566"


CREDS = Credentials("AKIDEXAMPLE", "secret")


class _Raw:
    def __init__(self, body: bytes):
        self._body = body

    def stream(self, *_a, **_k):
        yield self._body

    def read(self, *_a, **_k):
        body, self._body = self._body, b""
        return body


class _Sent(list):
    """Requests botocore would have sent, plus the canned ``answer`` returned to each."""

    answer: dict


@pytest.fixture
def sent(monkeypatch):
    """Every request botocore would put on the wire, answered with a canned response instead."""
    requests, answer = _Sent(), {"status": 200, "headers": {}, "body": b"{}"}

    def send(self, request):
        requests.append(request)
        return AWSResponse(request.url, answer["status"], answer["headers"], _Raw(answer["body"]))

    monkeypatch.setattr(botocore.httpsession.URLLib3Session, "send", send)
    requests.answer = answer
    return requests


@pytest.fixture
def no_backoff(monkeypatch):
    """botocore's real retry backoff, without the wait."""
    import botocore.endpoint

    monkeypatch.setattr(botocore.endpoint.time, "sleep", lambda _s: None)


def _step(service, operation, method="POST", path="/", headers=None, body=None, region=None):
    step = {
        "service": service,
        "operation": operation,
        "input": {"method": method, "path": path, "headers": headers or {}, "body": body or {}},
    }
    if region:
        step["region"] = region
    return step


def _fire(caller, step):
    return caller.fire(step["service"], step, step["input"]["body"])


def _scope(request) -> list[str]:
    """``[date, region, service]`` of the request's SigV4 credential scope."""
    auth = request.headers["Authorization"].decode()
    return auth.split("Credential=")[1].split(",")[0].split("/")[1:4]


def _both():
    return [BotocoreCaller(EMULATOR, "us-west-2", CREDS)]


def test_timeout_and_verify_reach_the_client_and_the_reset():
    caller = BotocoreCaller(
        "https://127.0.0.1:9297", "us-west-2", CREDS, verify_ssl=False, timeout=1.5
    )
    client = caller._client("sqs", "us-west-2")
    assert client.meta.config.read_timeout == 1.5
    assert client._endpoint.http_session._verify is False
    assert (caller.timeout, caller._verified()) == (1.5, False)


def test_verify_ssl_false_is_refused_for_a_non_loopback_endpoint():
    with pytest.raises(ValueError):
        BotocoreCaller("https://emulator.example.com", "us-west-2", CREDS, verify_ssl=False)


def test_timeout_and_verify_ssl_are_keyword_only():
    with pytest.raises(TypeError):
        BotocoreCaller(EMULATOR, "us-west-2", CREDS, True, 5)  # noqa: FBT003


@pytest.mark.parametrize(
    "region",
    ["@attacker.example/", "us-east-1@attacker.example", "us-east-1/../..", "US-EAST-1", "", None],
)
def test_a_region_that_is_not_a_region_is_refused(region):
    with pytest.raises(ValueError):
        assert_region_is_a_region(region)


def test_a_poisoned_step_region_never_reaches_the_wire(sent):
    step = _step("sqs", "ListQueues", region="us-east-1@attacker.example")
    with pytest.raises(ValueError):
        _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    assert sent == []


def test_signing_uses_the_target_region_not_the_step_literal(sent):
    step = _step("sqs", "ListQueues", region="us-west-2")
    _fire(BotocoreCaller(EMULATOR, "ap-south-1", CREDS), step)
    assert _scope(sent[0])[1] == "ap-south-1"


def test_the_binding_agrees_with_the_region_actually_signed(sent):
    step = _step("cost-optimization-hub", "ListRecommendations", region="us-east-1")
    caller = BotocoreCaller(EMULATOR, "us-west-2", CREDS)
    _fire(caller, step)
    assert _scope(sent[0])[1] == addressed_region(step, "us-west-2")


@pytest.mark.parametrize(
    "service,operation,headers,scope",
    [
        (
            "service-quotas",
            "ListServices",
            {"X-Amz-Target": "ServiceQuotasV20190624.ListServices"},
            "servicequotas",
        ),
        ("sesv2", "ListEmailIdentities", {}, "ses"),
        ("docdb", "DescribeDBClusters", {}, "rds"),
    ],
)
def test_the_signing_name_is_botocores(sent, service, operation, headers, scope):
    method = "GET" if service == "sesv2" else "POST"
    path = "/v2/email/identities" if service == "sesv2" else "/"
    for caller in _both():
        _fire(caller, _step(service, operation, method, path, headers))
    assert [_scope(r)[2] for r in sent] == [scope]


_PREFIXED = [
    # (service, operation, method, path, headers, body, real-AWS host)
    (
        "states",
        "StartSyncExecution",
        "POST",
        "/",
        {"X-Amz-Target": "AWSStepFunctions.StartSyncExecution"},
        {"stateMachineArn": "arn:aws:states:us-west-2:111111111111:stateMachine:x"},
        "sync-states.us-west-2.amazonaws.com",
    ),
    (
        "logs",
        "StartLiveTail",
        "POST",
        "/",
        {"X-Amz-Target": "Logs_20140328.StartLiveTail"},
        {"logGroupIdentifiers": ["arn:aws:logs:us-west-2:111111111111:log-group:g"]},
        "stream-logs.us-west-2.amazonaws.com",
    ),
    (
        "omics",
        "CreateSequenceStore",
        "POST",
        "/sequencestore",
        {},
        {"name": "s"},
        "control-storage-omics.us-west-2.amazonaws.com",
    ),
    (
        "servicediscovery",
        "DiscoverInstances",
        "POST",
        "/",
        {"X-Amz-Target": "Route53AutoNaming_v20170314.DiscoverInstances"},
        {"NamespaceName": "n", "ServiceName": "s"},
        "data-servicediscovery.us-west-2.amazonaws.com",
    ),
]


@pytest.mark.parametrize("service,operation,method,path,headers,body,aws_host", _PREFIXED)
def test_a_model_host_prefix_never_goes_onto_the_emulator_host(
    sent, service, operation, method, path, headers, body, aws_host
):
    """An emulator is reached at its endpoint host exactly, without the model's prefix."""
    step = _step(service, operation, method, path, headers, body)
    for caller in _both():
        _fire(caller, step)
    assert [urlsplit(r.url).hostname for r in sent] == ["localhost"]
    assert [urlsplit(r.url).path for r in sent] == [path]


def test_a_glued_prefix_set_after_the_pin_is_refused_on_an_emulator(sent):
    caller = BotocoreCaller(EMULATOR, "us-west-2", CREDS)
    client = caller._client("logs", "us-west-2")
    # After the endpoint pin, so the URL reaches the send guard as set here.
    client.meta.events.register_last(
        "before-sign",
        lambda request, **_: setattr(request, "url", "http://stream-localhost/"),
    )
    with pytest.raises(RefusedRequest, match="not the endpoint"):
        _fire(caller, _step(*_PREFIXED[1][:6]))
    assert sent == []


def test_an_unsigned_operation_is_sent_unsigned(sent):
    step = _step(
        "cognito-idp",
        "InitiateAuth",
        headers={"X-Amz-Target": "AWSCognitoIdentityProviderService.InitiateAuth"},
        body={"ClientId": "c", "AuthFlow": "USER_PASSWORD_AUTH"},
    )
    for caller in _both():
        _fire(caller, step)
    assert all("Authorization" not in r.headers for r in sent)


def test_the_recorded_query_headers_and_body_are_sent(sent):
    body = {"TableName": "t", "Limit": 0}
    step = _step(
        "dynamodb",
        "Scan",
        path="/?extra=1",
        headers={
            "X-Amz-Target": "DynamoDB_20120810.Scan",
            "Content-Type": "application/x-amz-json-1.0",
            "X-Custom": "v",
        },
        body=body,
    )
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    assert urlsplit(request.url).query == "extra=1"
    assert request.headers["X-Custom"] == b"v"
    assert json.loads(request.body) == body  # parameter validation is off: Limit=0 still goes


def test_a_cbor_body_is_sent_typed_by_the_operation(sent):
    yaml = b"static_resources: {}\n"
    body = {
        "proxyIdentifier": "arn:p",
        "configurationFile": {"configurationBytes": base64.b64encode(yaml).decode()},
    }
    headers = {"Content-Type": "application/cbor", "Smithy-Protocol": "rpc-v2-cbor"}
    step = _step(
        "elb-proxy",
        "UpdateProxyConfiguration",
        path="/service/ELBProxy/operation/UpdateProxyConfiguration",
        headers=headers,
        body=body,
    )
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    assert cbor2.loads(request.body)["configurationFile"]["configurationBytes"] == yaml


def test_a_recorded_transport_header_is_recomputed_not_replayed(sent):
    step = _step(
        "sqs",
        "ListQueues",
        headers={"Authorization": "AWS4-HMAC-SHA256 stale", "X-Amz-Date": "19700101T000000Z"},
    )
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    assert b"stale" not in request.headers["Authorization"]
    assert request.headers["X-Amz-Date"] != b"19700101T000000Z"


def test_a_modelled_checksum_header_keeps_the_recorded_value(sent):
    sent.answer.update(body=b"")
    step = _step(
        "s3",
        "PutObject",
        "PUT",
        "/b/k",
        {"x-amz-checksum-crc32": "AAAAAA==", "x-amz-sdk-checksum-algorithm": "CRC32"},
        body="hello",
    )
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    assert request.headers["x-amz-checksum-crc32"] == b"AAAAAA=="


def test_a_query_body_goes_through_botocores_customizations(sent):
    body = {
        "Action": "CopySnapshot",
        "Version": "2016-11-15",
        "SourceSnapshotId": "snap-1",
        "SourceRegion": "us-west-2",
        "PresignedUrl": "https://recorded.example/presigned",
    }
    step = _step(
        "ec2",
        "CopySnapshot",
        headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
        body=body,
    )
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    body = request.body if isinstance(request.body, str) else request.body.decode()
    fields = {k: v[0] for k, v in parse_qs(body).items()}
    assert fields["PresignedUrl"] == "https://recorded.example/presigned"
    assert fields["SourceSnapshotId"] == "snap-1"


def test_a_hyphenated_uri_label_is_recovered():
    caller = BotocoreCaller(EMULATOR, "us-west-2", CREDS)
    op = caller._client("mq", "us-west-2").meta.service_model.operation_model("DescribeBroker")
    step = _step("mq", "DescribeBroker", "GET", "/v1/brokers/b-123")
    assert _endpoint_params(op, step, {}) == {"BrokerId": "b-123"}


@pytest.mark.parametrize(
    "token,operation,path,headers,body,expected",
    [
        ("monitoring", "ListMetrics", "/", {}, {"Action": "ListMetrics"}, "cloudwatch"),
        (
            "states",
            "ListStateMachines",
            "/",
            {"X-Amz-Target": "AWSStepFunctions.ListStateMachines"},
            {},
            "stepfunctions",
        ),
        ("email", "ListIdentities", "/", {}, {"Version": "2010-12-01"}, "ses"),
        (
            "maps.geo",
            "GetSprites",
            "/styles/Standard/descriptor/Light/Default/sprites/sprites.png",
            {},
            {},
            "geo-maps",
        ),
        ("apigateway", "GetRestApis", "/restapis", {}, {}, "apigateway"),
        ("greengrass", "ListCoreDevices", "/greengrass/v2/coreDevices", {}, {}, "greengrassv2"),
    ],
)
def test_a_service_token_resolves_to_one_botocore_service(
    token, operation, path, headers, body, expected
):
    assert botocore_service(token, operation, path, headers, body) == expected


@pytest.mark.parametrize(
    "token,operation,path,expected",
    [
        ("apigateway", "GetVpcLinks", "/v2/vpclinks", "apigatewayv2"),
        ("es", "ListDomainNames", "/2021-01-01/domain", "opensearch"),
        ("greengrass", "ListDeployments", "/greengrass/v2/deployments", "greengrassv2"),
        ("apigateway", "GetVpcLinks", "/vpclinks", "apigateway"),
        ("es", "ListDomainNames", "/2015-01-01/domain", "es"),
        ("greengrass", "ListDeployments", "/greengrass/groups/g-1/deployments", "greengrass"),
        ("wisdom", "GetAssistant", "/assistants/a-1", "wisdom"),
        ("lambda", "ListTags", "/2017-03-31/tags/arn%3Aaws%3Alambda", "lambda"),
    ],
)
def test_a_client_name_shared_with_a_sibling_resolves_by_uri_template(
    token, operation, path, expected
):
    """The model whose template matches the path wins; the client name wins when both match."""
    assert botocore_service(token, operation, path, {}, {}) == expected


@pytest.mark.parametrize(
    "token,operation,target,expected",
    [
        (
            "kinesisanalytics",
            "AddApplicationInput",
            "KinesisAnalytics_20180523",
            "kinesisanalyticsv2",
        ),
        (
            "kinesisanalytics",
            "AddApplicationInput",
            "KinesisAnalytics_20150814",
            "kinesisanalytics",
        ),
        ("sms-voice", "CreateConfigurationSet", "PinpointSMSVoiceV2", "pinpoint-sms-voice-v2"),
    ],
)
def test_a_target_prefix_picks_the_model_it_names(token, operation, target, expected):
    """A hint naming only another service picks it over the client name, at the ``/`` path."""
    headers = {"X-Amz-Target": f"{target}.{operation}"}
    assert botocore_service(token, operation, "/", headers, {}) == expected


def test_a_hint_shared_with_a_sibling_keeps_the_client_name():
    """``rds``, ``neptune`` and ``docdb`` share an API version, so the client name decides."""
    body = {"Action": "AddTagsToResource", "Version": "2014-10-31"}
    assert botocore_service("rds", "AddTagsToResource", "/", {}, body) == "rds"


def test_a_slash_template_matches_no_path():
    """A JSON or query operation's ``/`` template is no evidence for its model."""
    assert not _uri_matches("kinesisanalytics", "AddApplicationInput", "/")
    assert not _uri_matches("rds", "AddTagsToResource", "/")


def test_an_error_response_is_graded_raw(sent):
    sent.answer.update(
        status=400, headers={"x-amzn-ErrorType": "ValidationException"}, body=b'{"message": "bad"}'
    )
    response = _fire(
        BotocoreCaller(EMULATOR, "us-west-2", CREDS),
        _step("dynamodb", "ListTables", headers={"X-Amz-Target": "DynamoDB_20120810.ListTables"}),
    )
    assert (response.status, response.body, response.transport_error) == (
        400,
        {"message": "bad"},
        None,
    )
    assert response.headers["x-amzn-errortype"] == "ValidationException"


@pytest.mark.parametrize(
    ("step", "headers", "body", "code"),
    [
        (
            _step("dynamodb", "DescribeTable", headers={"X-Amz-Target": "DynamoDB_20120810.X"}),
            {},
            b'{"__type": "com.amazonaws.dynamodb.v20120810#ResourceNotFoundException"}',
            "ResourceNotFoundException",
        ),
        (
            _step("sqs", "GetQueueUrl", headers={"X-Amz-Target": "AmazonSQS.GetQueueUrl"}),
            {"x-amzn-query-error": "AWS.SimpleQueueService.NonExistentQueue;Sender"},
            b'{"__type": "com.amazonaws.sqs#QueueDoesNotExist"}',
            "AWS.SimpleQueueService.NonExistentQueue",
        ),
        (
            _step("ec2", "DescribeVpcs", body={"Action": "DescribeVpcs", "Version": "2016-11-15"}),
            {"Content-Type": "text/xml"},
            b"<Response><Errors><Error><Code>InvalidVpcID.NotFound</Code>"
            b"<Message>gone</Message></Error></Errors></Response>",
            "InvalidVpcID.NotFound",
        ),
    ],
)
def test_an_error_response_carries_the_code_botocore_reads(sent, step, headers, body, code):
    sent.answer.update(status=400, headers=headers, body=body)
    response = _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    assert response.status == 400 and response.error_code == code


def test_a_success_carries_no_error_code(sent):
    response = _fire(
        BotocoreCaller(EMULATOR, "us-west-2", CREDS),
        _step("dynamodb", "ListTables", headers={"X-Amz-Target": "DynamoDB_20120810.ListTables"}),
    )
    assert response.status == 200 and response.error_code is None


def test_a_response_botocore_cannot_parse_is_still_graded(sent):
    sent.answer.update(status=200, headers={"Content-Type": "text/xml"}, body=b"<unclosed")
    response = _fire(
        BotocoreCaller(EMULATOR, "us-west-2", CREDS),
        _step(
            "ec2", "DescribeRegions", body={"Action": "DescribeRegions", "Version": "2016-11-15"}
        ),
    )
    assert response.status == 200 and response.transport_error is None


@pytest.mark.parametrize("status", [500, 503, 429])
def test_an_emulators_error_response_is_graded_once_never_resent(sent, no_backoff, status):
    """A 5xx or 429 is the emulator's answer; a resend would re-run a mutating call."""
    sent.answer.update(status=status, body=b'{"__type": "InternalFailure"}')
    response = _fire(
        BotocoreCaller(EMULATOR, "us-west-2", CREDS),
        _step("sqs", "CreateQueue", headers={"X-Amz-Target": "AmazonSQS.CreateQueue"}),
    )
    assert response.status == status and len(sent) == 1


def _failing_then(monkeypatch, failures, status=200):
    """The transport raises each of ``failures`` in turn, then answers ``status``."""
    calls = []

    def send(self, request):
        calls.append(request)
        if len(calls) <= len(failures):
            raise failures[len(calls) - 1](request.url)
        return AWSResponse(request.url, status, {}, _Raw(b"{}"))

    monkeypatch.setattr(botocore.httpsession.URLLib3Session, "send", send)
    waits = []
    monkeypatch.setattr("fidelity_tests_runner.wire.caller.time.sleep", waits.append)
    return calls, waits


def _refused(url):
    from botocore.exceptions import EndpointConnectionError

    return EndpointConnectionError(endpoint_url=url, error="refused")


def _closed(url):
    from botocore.exceptions import ConnectionClosedError

    return ConnectionClosedError(endpoint_url=url, error="reset by peer")


def _connect_timeout(url):
    from botocore.exceptions import ConnectTimeoutError

    return ConnectTimeoutError(endpoint_url=url, error="timed out")


def _read_timeout(url):
    from botocore.exceptions import ReadTimeoutError

    return ReadTimeoutError(endpoint_url=url, error="timed out")


@pytest.mark.parametrize("failure", [_refused, _connect_timeout])
def test_an_emulator_step_that_got_no_response_is_resent(monkeypatch, no_backoff, failure):
    calls, waits = _failing_then(monkeypatch, [failure])
    response = _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), _step("sqs", "ListQueues"))
    assert response.status == 200 and len(calls) == 2
    assert waits == [TRANSPORT_RETRY_WAITS[0]]


def test_an_emulator_step_resend_is_bounded(monkeypatch, no_backoff):
    calls, waits = _failing_then(monkeypatch, [_refused] * 10)
    response = _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), _step("sqs", "ListQueues"))
    assert response.status is None and "Could not connect" in response.transport_error
    assert len(calls) == len(TRANSPORT_RETRY_WAITS) + 1
    assert waits == list(TRANSPORT_RETRY_WAITS)


def test_an_emulator_read_timeout_is_not_resent(monkeypatch, no_backoff):
    """The emulator has the request: resending a mutating call could apply it twice."""
    calls, waits = _failing_then(monkeypatch, [_read_timeout])
    response = _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), _step("sqs", "ListQueues"))
    assert response.status is None and "Read timeout" in response.transport_error
    assert len(calls) == 1 and waits == []


def test_an_emulator_connection_closed_before_the_status_line_is_not_resent(
    monkeypatch, no_backoff
):
    """The emulator may have applied the request before the connection dropped."""
    calls, waits = _failing_then(monkeypatch, [_closed])
    response = _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), _step("sqs", "ListQueues"))
    assert response.status is None and response.transport_error
    assert len(calls) == 1 and waits == []


def test_nothing_listening_is_a_transport_error_not_a_crash(no_backoff):
    caller = BotocoreCaller("http://127.0.0.1:1", "us-west-2", CREDS, timeout=1)
    response = _fire(caller, _step("sqs", "ListQueues"))
    assert response.status is None and response.transport_error


def test_an_operation_no_model_defines_is_a_transport_error(sent):
    response = _fire(
        BotocoreCaller(EMULATOR, "us-west-2", CREDS), _step("docdb", "DescribeUnicorns")
    )
    assert "no single botocore service" in response.transport_error and sent == []


@pytest.mark.parametrize("path", ["@attacker.example/x", "attacker.example/x"])
def test_a_relative_recorded_path_is_refused(sent, path):
    with pytest.raises(RefusedRequest):
        _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), _step("sqs", "ListQueues", path=path))
    assert sent == []


def test_a_host_other_than_the_emulator_set_after_the_pin_is_refused(sent, monkeypatch):
    caller = BotocoreCaller(EMULATOR, "us-west-2", CREDS)
    client = caller._client("sqs", "us-west-2")
    # After the endpoint pin, so the URL reaches the send guard as set here.
    client.meta.events.register_last(
        "before-sign",
        lambda request, **_: setattr(request, "url", "https://sqs.us-west-2.amazonaws.com/"),
    )
    with pytest.raises(RefusedRequest, match="not the endpoint"):
        _fire(caller, _step("sqs", "ListQueues"))
    assert sent == []


class _Server:
    """A loopback HTTP server answering every request with ``status``, recording each one."""

    def __init__(self, status=200, headers=None):
        seen, outer = [], self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                seen.append((self.command, self.path, dict(self.headers), self.rfile.read(length)))
                self.send_response(outer.status)
                for k, v in (outer.headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST = do_PUT = _answer

            def log_message(self, *_a):
                pass

        self.status, self.headers, self.seen = status, headers, seen
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


def test_a_3xx_is_the_answer_being_graded_not_a_hop_to_follow():
    server = _Server(302, {"Location": "http://127.0.0.1:1/elsewhere"})
    try:
        response = _fire(BotocoreCaller(server.url, "us-west-2", CREDS), _step("sqs", "ListQueues"))
    finally:
        server.close()
    assert response.status == 302 and len(server.seen) == 1


def test_the_graded_status_is_the_wires_not_botocores_reading(sent, no_backoff):
    """botocore's S3 handler reads a 200 carrying an error as a 500; the wire said 200."""
    sent.answer.update(
        status=200,
        headers={"Content-Type": "application/xml"},
        body=b"<Error><Code>X</Code></Error>",
    )
    step = _step("s3", "CopyObject", "PUT", "/b/k", {"x-amz-copy-source": "/src/k"})
    response = _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    assert response.status == 200


def test_the_private_http_session_botocore_exposes_still_exists():
    """The capture wraps ``_endpoint.http_session.send``; a botocore upgrade could move it."""
    client = BotocoreCaller(EMULATOR, "us-west-2", CREDS)._client("sqs", "us-west-2")
    assert callable(client._endpoint.http_session.send)


def test_an_emulators_throttle_is_graded_not_waited_out(sent, no_backoff, monkeypatch):
    import fidelity_tests_runner.wire.caller as caller_module

    waits = []
    monkeypatch.setattr(caller_module.time, "sleep", waits.append)
    sent.answer.update(status=429, headers={"x-amzn-ErrorType": "TooManyRequestsException"})
    response = _fire(
        BotocoreCaller(EMULATOR, "us-west-2", CREDS),
        _step("apigateway", "GetRestApis", "GET", "/restapis"),
    )
    assert response.status == 429
    assert waits == []
    assert len(sent) == 1


_JOBS = "https://a1b2c3d4e5f6g7.jobs.iot.us-west-2.amazonaws.com"


def _jobs_step(endpoint=_JOBS):
    step = _step("iot-jobs-data", "GetPendingJobExecutions", "GET", "/things/t/jobs")
    step["endpoint"] = endpoint
    return step


def test_an_emulator_receives_a_declared_endpoint_step_at_its_own(sent):
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), _jobs_step())
    (request,) = sent
    assert urlsplit(request.url).hostname == "localhost"


_NEPTUNE = "https://db.cluster-c1a2b3.us-west-2.neptune.amazonaws.com:8182"


_ARC = "https://a1b2c3d4.route53-recovery-cluster.us-west-2.amazonaws.com/v1"


def _neptune_step(endpoint=_NEPTUNE):
    step = _step("neptunedata", "GetEngineStatus", "GET", "/status")
    step["endpoint"] = endpoint
    return step


def _arc_step(endpoint=_ARC):
    step = _step("route53-recovery-cluster", "ListRoutingControls", path="/v1/", body={})
    step["endpoint"] = endpoint
    return step


_PAYLOAD = "sim2real-checksum-integrity-payload"


def _trailer_step(headers=None, operation="PutObject"):
    return _step("s3", operation, "PUT", "/b/k", headers or {}, body=_PAYLOAD)


def _drain(request) -> bytes:
    body = request.body
    return body.read() if hasattr(body, "read") else bytes(body)


def _lower(request) -> dict:
    return {k.lower(): v for k, v in request.headers.items()}


def _b64(digest: bytes) -> bytes:
    return base64.b64encode(digest)


@pytest.mark.parametrize("caller", _both(), ids=["emulator"])
def test_a_declared_trailer_checksum_is_framed_aws_chunked_on_both_targets(sent, caller):
    sent.answer.update(body=b"")
    step = _trailer_step({"x-amz-checksum-crc64nvme": "AAAAAAAAAAA="})
    step["input"]["checksum"] = {"algorithm": "CRC64NVME", "in": "trailer"}
    _fire(caller, step)
    (request,) = sent
    headers = _lower(request)
    assert headers["content-encoding"] == b"aws-chunked"
    assert headers["x-amz-trailer"] == b"x-amz-checksum-crc64nvme"
    assert headers["x-amz-content-sha256"] == b"STREAMING-UNSIGNED-PAYLOAD-TRAILER"
    assert headers["x-amz-decoded-content-length"] == str(len(_PAYLOAD)).encode()
    assert headers["x-amz-sdk-checksum-algorithm"] == b"CRC64NVME"
    assert "x-amz-checksum-crc64nvme" not in headers  # the value travels in the trailer
    crc = crt_checksums.crc64nvme(_PAYLOAD.encode()).to_bytes(8, "big")
    body = _drain(request)
    assert _PAYLOAD.encode() in body
    assert b"x-amz-checksum-crc64nvme:" + _b64(crc) in body  # computed, not the recorded value


def test_an_undeclared_streaming_checksum_on_an_http_emulator_has_no_trailer(sent):
    sent.answer.update(body=b"")
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), _trailer_step())
    (request,) = sent
    assert "x-amz-trailer" not in _lower(request)


def test_a_declared_header_checksum_is_computed_not_replayed(sent):
    sent.answer.update(body=b"")
    step = _trailer_step(
        {"x-amz-checksum-sha256": "stale", "x-amz-sdk-checksum-algorithm": "CRC32"}
    )
    step["input"]["checksum"] = {"algorithm": "SHA256", "in": "header"}
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    headers = _lower(request)
    assert headers["x-amz-checksum-sha256"] == _b64(hashlib.sha256(_PAYLOAD.encode()).digest())
    assert headers["x-amz-sdk-checksum-algorithm"] == b"SHA256"
    assert "x-amz-trailer" not in headers


def test_a_declared_checksum_keeps_the_other_recorded_headers(sent):
    sent.answer.update(body=b"")
    step = _trailer_step({"x-amz-meta-checksum-note": "kept", "x-amz-checksum-crc32": "stale"})
    step["input"]["checksum"] = {"algorithm": "CRC64NVME", "in": "trailer"}
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    headers = _lower(request)
    assert headers["x-amz-meta-checksum-note"] == b"kept"
    assert "x-amz-checksum-crc32" not in headers


@pytest.mark.parametrize(
    "operation,checksum,why",
    [
        ("GetObject", {"algorithm": "CRC32", "in": "header"}, "takes no request checksum"),
        ("PutObject", {"algorithm": "FOO", "in": "trailer"}, "models no FOO checksum"),
        ("PutBucketPolicy", {"algorithm": "CRC32", "in": "trailer"}, "streams no body"),
    ],
)
def test_a_checksum_the_model_cannot_carry_is_refused(sent, operation, checksum, why):
    step = _trailer_step(operation=operation)
    step["input"]["checksum"] = checksum
    with pytest.raises(RefusedRequest, match=why):
        _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    assert sent == []


@pytest.mark.parametrize("name", ["Content-Encoding", "content-encoding"])
def test_a_recorded_content_encoding_survives_the_trailer_whatever_its_case(sent, name):
    sent.answer.update(body=b"")
    step = _trailer_step({name: "gzip", "content-length": "7"})
    step["input"]["checksum"] = {"algorithm": "CRC32", "in": "trailer"}
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    headers = _lower(request)
    assert headers["content-encoding"] == b"gzip,aws-chunked"
    assert "content-length" not in headers  # chunked: the recorded length would misframe it


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


_FORM = "application/x-www-form-urlencoded; charset=utf-8"


_FSX = {"X-Amz-Target": "AWSSimbaAPIService_v20180301.DeleteFileSystem"}


def _fsx_delete(**extra):
    return _step("fsx", "DeleteFileSystem", headers=_FSX, body={"FileSystemId": "fs-1", **extra})


@pytest.mark.parametrize("endpoint", [EMULATOR])
def test_a_left_out_body_token_is_sent_as_recorded(sent, endpoint):
    """A raw request without the token sends none, so AWS's refusal of it can be graded."""
    _fire(BotocoreCaller(endpoint, "us-west-2", CREDS), _fsx_delete())
    (request,) = sent
    assert json.loads(request.body) == {"FileSystemId": "fs-1"}


@pytest.mark.parametrize("token", ["", "tok-1"])
def test_a_token_the_step_sends_is_kept(sent, token):
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), _fsx_delete(ClientRequestToken=token))
    (request,) = sent
    assert json.loads(request.body)["ClientRequestToken"] == token


def test_an_operation_with_no_token_member_is_sent_as_recorded(sent):
    step = _step(
        "dynamodb",
        "Scan",
        headers={"X-Amz-Target": "DynamoDB_20120810.Scan"},
        body={"TableName": "t"},
    )
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    assert json.loads(request.body) == {"TableName": "t"}


def test_a_left_out_query_string_token_is_sent_as_recorded(sent):
    step = _step("accessanalyzer", "DeleteAnalyzer", "DELETE", "/analyzer/a1?x=1", body=None)
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    assert parse_qs(urlsplit(request.url).query) == {"x": ["1"]}


def test_a_header_token_is_botocores_own(sent):
    """botocore serializes a header token itself, and the recorded headers keep it."""
    step = _step(
        "bedrock",
        "StartAutomatedReasoningPolicyBuildWorkflow",
        path="/automated-reasoning-policies/p/build-workflows/INGEST_CONTENT/start",
        body={},
    )
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    assert _UUID.fullmatch(request.headers["x-amz-client-token"].decode())


def test_a_left_out_ec2_form_token_is_sent_as_recorded(sent):
    step = _step(
        "ec2",
        "AllocateIpamPoolCidr",
        headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
        body={"Action": "AllocateIpamPoolCidr", "Version": "2016-11-15", "IpamPoolId": "p-1"},
    )
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    body = request.body if isinstance(request.body, str) else request.body.decode()
    fields = {k: v[0] for k, v in parse_qs(body).items()}
    assert fields["IpamPoolId"] == "p-1" and "ClientToken" not in fields


@pytest.mark.parametrize(
    ("recorded", "token"),
    [({}, None), ({"ClientToken": "mine"}, "mine"), ({"ClientToken": ""}, "")],
)
def test_run_instances_sends_the_recorded_token_or_none(sent, recorded, token):
    body = {"Action": "RunInstances", "Version": "2016-11-15", "ImageId": "ami-1", **recorded}
    step = _step("ec2", "RunInstances", headers={"Content-Type": _FORM}, body=body)
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    text = request.body if isinstance(request.body, str) else request.body.decode()
    fields = parse_qs(text, keep_blank_values=True)
    assert "clientToken" not in fields
    assert fields.get("ClientToken") == (None if token is None else [token])


def test_an_empty_query_string_token_is_kept(sent):
    step = _step(
        "accessanalyzer", "DeleteAnalyzer", "DELETE", "/analyzer/a1?clientToken=", body=None
    )
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    assert parse_qs(urlsplit(request.url).query, keep_blank_values=True)["clientToken"] == [""]


def test_a_rest_xml_body_token_is_not_filled(sent):
    sent.answer.update(body=b"")
    step = _step(
        "s3control",
        "CreateJob",
        path="/v20180820/jobs",
        headers={"x-amz-account-id": "123456789012"},
        body={},
    )
    _fire(BotocoreCaller(EMULATOR, "us-west-2", CREDS), step)
    (request,) = sent
    assert b"ClientRequestToken" not in (request.body or b"")


class _StubCaller:
    def __init__(self, body=None, status=200, region="us-east-1"):
        self._body = body if body is not None else {}
        self._status = status
        self.region = region

    def reset(self, path):
        return None

    def fire(self, service, step, body):
        return StepResponse(self._status, self._body, {}, None)


def _fixture(golden_body, *, step_region="us-west-2", bindings=None, minted=None):
    doc = {
        "schema": "sim2real-fixture/v3",
        "id": "f",
        "bindings": bindings if bindings is not None else [{"name": "region", "kind": "env"}],
        "phases": [{"name": "task", "kind": "script"}],
        "steps": [
            {
                "index": 1,
                "phase": "task",
                "service": "sqs",
                "operation": "GetQueueUrl",
                "region": step_region,
                "input": {"method": "POST", "path": "/", "headers": {}, "body": {}},
                "output": {"status": 200, "body": golden_body},
                "match": {"mode": "golden"},
            }
        ],
    }
    if minted:
        doc["bindings"] = list(doc["bindings"]) + minted
    return doc


def test_region_binding_resolves_to_the_target_not_the_capture_region():
    """``{{region}}`` resolves to the target region, so a region-echoing emulator is caught."""
    doc = _fixture({"QueueArn": "arn:aws:sqs:{{region}}:1:q"}, step_region="us-west-2")
    caller = _StubCaller({"QueueArn": "arn:aws:sqs:us-west-2:1:q"}, region="us-east-1")
    verdicts = replay_fixture(doc, caller, account="1", region="us-east-1")
    v = verdicts[0]
    assert v.expected_body == {"QueueArn": "arn:aws:sqs:us-east-1:1:q"}, (
        "the golden must be resolved against the TARGET's region"
    )
    assert v.passed is False, "a target answering with the capture region is a divergence"


def test_a_target_answering_in_its_own_region_passes():
    doc = _fixture({"QueueArn": "arn:aws:sqs:{{region}}:1:q"}, step_region="us-west-2")
    caller = _StubCaller({"QueueArn": "arn:aws:sqs:eu-west-1:1:q"}, region="eu-west-1")
    v = replay_fixture(doc, caller, account="1", region="eu-west-1")[0]
    assert v.passed is True and v.diffs == []


def _signed_scope(monkeypatch, caller, service, step) -> str:
    """The SigV4 credential scope botocore would send ``step`` with; nothing leaves the process."""
    import botocore.httpsession
    from botocore.awsrequest import AWSResponse

    seen = {}

    class _Raw:
        def stream(self, *_a, **_k):
            yield b"{}"

    def send(self, request):
        seen["auth"] = request.headers["Authorization"].decode()
        return AWSResponse(request.url, 200, {}, _Raw())

    monkeypatch.setattr(botocore.httpsession.URLLib3Session, "send", send)
    caller.fire(service, step, {})
    return seen["auth"].split("Credential=")[1].split(",")[0]


def test_the_signed_credential_scope_names_the_target_region(monkeypatch):
    """The caller signs for the target region, read from the SigV4 credential scope."""
    from fidelity_tests_runner.wire.caller import BotocoreCaller, Credentials

    caller = BotocoreCaller("http://localhost:9999", "ap-south-1", Credentials("A" * 20, "s" * 40))
    step = {
        "operation": "ListQueues",
        "region": "us-west-2",  # the capture region — must NOT be what we sign for
        "input": {"method": "POST", "path": "/", "headers": {}, "body": {}},
    }
    scope = _signed_scope(monkeypatch, caller, "sqs", step)
    assert "/ap-south-1/" in scope, f"signed for the wrong region: {scope}"
    assert "/us-west-2/" not in scope, f"signed for the CAPTURE region: {scope}"


@pytest.mark.parametrize(
    "service,recorded",
    [
        ("cost-optimization-hub", "us-east-1"),  # endpoints.json lists us-east-1 and nothing else
        ("pricing", "us-east-1"),  # listed for ap-south-1/eu-central-1/us-east-1 only
        ("scn", "us-east-1"),  # no botocore model
        ("marketplace-catalog", "us-east-1"),
        ("invoicing", "us-east-1"),  # absent from endpoints.json: ruleset-only, unverifiable
        ("bcm-data-exports", "us-east-1"),
        ("artifact", "us-east-1"),
        ("tax", "us-east-1"),  # no botocore model at all
    ],
)
def test_a_service_absent_from_the_target_region_is_addressed_where_it_exists(service, recorded):
    """A service absent from the target region keeps its recorded region."""
    assert effective_region(service, "us-west-2", recorded) == recorded


def test_a_model_less_token_is_not_looked_up_by_prefix():
    """A token without a botocore model is absent; its prefix is not looked up directly."""
    assert _region_is_available("tax", "us-west-2") is False
    assert _region_is_available("tax", "us-east-1") is False


def test_host_existence_is_not_used_as_the_reference():
    """Availability comes from endpoint data, not DNS: these hosts resolve but do not serve."""
    assert _region_is_available("pricing", "us-west-2") is False
    assert _region_is_available("scn", "us-west-2") is False


@pytest.mark.parametrize(
    "service,recorded",
    [
        ("wafv2", "us-east-1"),
        ("transfer", "us-east-1"),
        ("ecr-public", "us-east-1"),
        ("fms", "us-east-1"),
        ("kinesis", "us-east-1"),
        ("ec2", "us-east-1"),
        ("appconfig", "us-east-1"),
        ("braket", "us-west-1"),
    ],
)
def test_a_portable_service_still_follows_the_target(service, recorded):
    """A service endpoint data places in the target region follows the target."""
    assert effective_region(service, "us-west-2", recorded) == "us-west-2"


@pytest.mark.parametrize("service", ["iam", "route53", "organizations", "health"])
def test_a_global_service_follows_the_target_because_botocore_normalises_it(service):
    """A global service follows the target region; botocore resolves it identically everywhere."""
    assert _region_is_available(service, "us-west-2") is True
    assert effective_region(service, "us-west-2", "us-east-1") == "us-west-2"


def test_the_binding_agrees_with_the_region_actually_addressed():
    """A pinned service is addressed in the region ``{{region}}`` resolves to."""
    doc = _fixture({"x": "{{region}}"}, step_region="us-east-1")
    doc["steps"][0]["service"] = "cost-optimization-hub"
    assert _fixture_region(doc, "us-west-2") == "us-east-1"


def test_a_portable_fixtures_binding_follows_the_target():
    doc = _fixture({"x": "{{region}}"}, step_region="us-east-1")
    doc["steps"][0]["service"] = "wafv2"
    assert _fixture_region(doc, "eu-west-1") == "eu-west-1"


def test_signing_follows_the_pin_for_a_region_locked_service(monkeypatch):
    """A region-locked service is signed for its recorded region."""
    from fidelity_tests_runner.wire.caller import BotocoreCaller, Credentials

    caller = BotocoreCaller("http://localhost:9999", "us-west-2", Credentials("A" * 20, "s" * 40))
    step = {
        "operation": "ListRecommendations",
        "region": "us-east-1",
        "input": {"method": "POST", "path": "/", "headers": {}, "body": {}},
    }
    scope = _signed_scope(monkeypatch, caller, "cost-optimization-hub", step)
    assert "/us-east-1/" in scope, (
        f"a region-locked service must be signed where it exists: {scope}"
    )


@pytest.mark.parametrize(
    "poison", ["@attacker.example/", "us-east-1@attacker.example", "us-east-1/../..", "US-EAST-1"]
)
def test_a_poisoned_step_region_is_still_refused(poison):
    """A step region that is not a region name is refused before anything is resolved."""
    from fidelity_tests_runner.wire.caller import BotocoreCaller, Credentials

    caller = BotocoreCaller("http://localhost:9999", "us-east-1", Credentials("A" * 20, "s" * 40))

    class _Explode:
        def request(self, **kw):
            raise AssertionError(f"a request was made: {kw.get('url')!r}")

    caller.session = _Explode()
    step = {"region": poison, "input": {"method": "POST", "path": "/", "headers": {}}}
    with pytest.raises(ValueError, match="refusing region"):
        caller.fire("sqs", step, {})


def test_a_real_declared_region_is_still_accepted():
    assert_region_is_a_region("us-west-2")


def _mint_step(golden_body, actual_body):
    step = {
        "index": 1,
        "phase": "task",
        "service": "cognito-idp",
        "operation": "InitiateAuth",
        "region": "us-west-2",
        "input": {"method": "POST", "path": "/", "headers": {}, "body": {}},
        "output": {"status": 200, "body": golden_body},
        "match": {"mode": "golden"},
    }
    mint_map = {("task", 1): [("token", "$.AccessToken", None)]}
    caller = _StubCaller(actual_body)
    return _run_step(step, "task", caller, {}, mint_map)


def test_a_step_cannot_mint_the_value_its_own_golden_asserts():
    """A value minted by a step cannot satisfy that step's own golden."""
    v = _mint_step({"AccessToken": "{{token}}"}, {"AccessToken": "WHATEVER-THE-TARGET-SAID"})
    assert v.passed is False, "a self-minted golden must not pass unconditionally"
    assert v.diffs, "the unresolved binding must not silently become the actual value"


def test_a_minted_value_is_still_available_to_later_steps():
    """A minted value is bound for later steps."""
    bindings: dict[str, str] = {}
    step = {
        "index": 1,
        "phase": "task",
        "service": "cognito-idp",
        "operation": "InitiateAuth",
        "region": "us-west-2",
        "input": {"method": "POST", "path": "/", "headers": {}, "body": {}},
        "output": {"status": 200, "body": None},
        "match": {"mode": "status-only"},
    }
    _run_step(
        step,
        "task",
        _StubCaller({"AccessToken": "tok-123"}),
        bindings,
        {("task", 1): [("token", "$.AccessToken", None)]},
    )
    assert bindings["token"] == "tok-123"


def test_a_transient_lookup_failure_is_not_cached(monkeypatch):
    """A failed availability lookup is not cached."""
    import fidelity_tests_runner.wire.caller as caller_mod
    from fidelity_tests_runner.botocore_sessions import MODELS

    caller_mod._REGION_AVAILABILITY.pop(("wafv2", "us-west-2"), None)
    calls = {"n": 0}
    real_list = MODELS.get_available_services

    def _flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("transient")
        return real_list()

    monkeypatch.setattr(MODELS, "get_available_services", _flaky)
    assert caller_mod._region_is_available("wafv2", "us-west-2") is None, "the transient failure"
    assert ("wafv2", "us-west-2") not in caller_mod._REGION_AVAILABILITY, (
        "a transient failure must not be memoized"
    )
    assert caller_mod._region_is_available("wafv2", "us-west-2") is True, "the retry recovers"


def test_an_authoritative_answer_is_cached():
    import fidelity_tests_runner.wire.caller as caller_mod

    caller_mod._REGION_AVAILABILITY.pop(("cost-optimization-hub", "us-west-2"), None)
    assert caller_mod._region_is_available("cost-optimization-hub", "us-west-2") is False
    assert caller_mod._REGION_AVAILABILITY[("cost-optimization-hub", "us-west-2")] is False


@pytest.mark.parametrize("service", ["ecr-public", "wafv2", "health", "notifications"])
def test_a_region_locked_step_keeps_its_region(service):
    """botocore places these in us-west-2, where AWS refuses the call; the test says so."""
    assert effective_region(service, "us-west-2", "us-east-1", locked=True) == "us-east-1"
    assert effective_region(service, "us-west-2", "us-east-1") == "us-west-2"


def test_a_region_locked_step_without_a_region_follows_the_target():
    assert effective_region("wafv2", "us-west-2", None, locked=True) == "us-west-2"


def test_a_region_locked_fixtures_binding_is_its_locked_region():
    doc = _fixture({"x": "{{region}}"}, step_region="us-east-1")
    doc["steps"][0]["service"] = "wafv2"
    doc["steps"][0]["region_locked"] = True
    assert _fixture_region(doc, "us-west-2") == "us-east-1"


def test_a_region_locked_step_is_signed_for_its_region(monkeypatch):
    from fidelity_tests_runner.wire.caller import BotocoreCaller, Credentials

    caller = BotocoreCaller("http://localhost:9999", "us-west-2", Credentials("A" * 20, "s" * 40))
    step = {
        "operation": "ListWebACLs",
        "region": "us-east-1",
        "region_locked": True,
        "input": {
            "method": "POST",
            "path": "/",
            "headers": {"X-Amz-Target": "AWSWAF_20190729.ListWebACLs"},
            "body": {"Scope": "CLOUDFRONT"},
        },
    }
    scope = _signed_scope(monkeypatch, caller, "wafv2", step)
    assert "/us-east-1/" in scope, scope


@pytest.fixture
def no_cold_sessions(monkeypatch):
    """Any botocore session built after import fails the test."""

    def refuse(*_a, **_k):
        raise AssertionError("a lookup built a botocore session of its own")

    monkeypatch.setattr(botocore.session, "get_session", refuse)
    monkeypatch.setattr(botocore.session, "Session", refuse)


@pytest.fixture
def cold_memos():
    """The per-service lookups, emptied so each reads its model again, and emptied afterwards.

    The service index is built first: it reads a session of its own, once per process.
    """
    memos = (
        caller_module._service_model,
        caller_module._request_uri,
        paginate._page_tokens,
    )
    for memo in memos:
        memo.cache_clear()
    caller_module._service_index()
    yield
    for memo in memos:
        memo.cache_clear()


def test_model_lookups_reuse_the_process_session(cold_memos, no_cold_sessions):
    caller_module._REGION_AVAILABILITY.pop(("kinesis", "eu-west-3"), None)

    assert caller_module.botocore_service("dynamodb", "GetItem", "/", {}, {}) == "dynamodb"
    assert (
        caller_module._request_uri("lambda", "Invoke")
        == "/2015-03-31/functions/{FunctionName}/invocations"
    )
    assert paginate._page_tokens("sqs", "ListQueues") == frozenset({"NextToken"})
    assert caller_module._region_is_available("kinesis", "eu-west-3") is True


def test_the_service_index_keeps_no_model_in_the_process_session(monkeypatch):
    fresh = SharedSession()
    monkeypatch.setattr(caller_module, "MODELS", fresh)
    caller_module._service_index.cache_clear()

    assert "dynamodb" in caller_module._service_index()["dynamodb"]
    assert fresh._session.get_component("data_loader")._cache == {}


class _Recording:
    """A client factory that records each service it builds a client for, via ``CLIENTS``."""

    def __init__(self):
        self.services = []

    def create_client(self, service, *args, **kwargs):
        self.services.append(service)
        return CLIENTS.create_client(service, *args, **kwargs)


def test_callers_share_the_client_session_unless_given_one():
    assert BotocoreCaller("http://127.0.0.1:1", "us-east-1", CREDS)._session is CLIENTS
    assert MODELS is not CLIENTS


def test_a_given_or_assigned_session_builds_the_callers_clients(sent):  # noqa: F811
    step = _step("sqs", "ListQueues", body={"Action": "ListQueues", "Version": "2012-11-05"})
    given = _Recording()
    _fire(BotocoreCaller("http://127.0.0.1:4566", "us-east-1", CREDS, session=given), step)

    assigned = _Recording()
    later = BotocoreCaller("http://127.0.0.1:4567", "us-east-1", CREDS)
    later._session = assigned  # as an embedding runner hands a caller its own session
    _fire(later, step)

    assert (given.services, assigned.services) == (["sqs"], ["sqs"])
    assert [urlsplit(r.url).port for r in sent] == [4566, 4567]


def test_each_caller_keeps_its_own_endpoint_and_keys(sent):  # noqa: F811
    one = BotocoreCaller("http://127.0.0.1:4566", "us-east-1", Credentials("AKIDONE", "s1"))
    two = BotocoreCaller("http://127.0.0.1:4567", "us-east-1", Credentials("AKIDTWO", "s2"))
    step = _step("sqs", "ListQueues", body={"Action": "ListQueues", "Version": "2012-11-05"})

    _fire(one, step)
    _fire(two, step)

    assert [urlsplit(r.url).port for r in sent] == [4566, 4567]
    keys = [r.headers["Authorization"].decode().split("Credential=")[1][:7] for r in sent]
    assert keys == ["AKIDONE", "AKIDTWO"]


def test_an_s3_call_leaves_the_model_lookups_template_whole(sent, cold_memos):  # noqa: F811
    s3 = BotocoreCaller("http://127.0.0.1:4566", "us-east-1", CREDS)._client("s3", "us-east-1")
    s3.get_object(Bucket="b", Key="k")

    assert caller_module._request_uri("s3", "GetObject") == "/{Bucket}/{Key+}"


def test_every_session_use_holds_its_lock(monkeypatch):
    session = SharedSession()
    held = []

    class Recording:
        def __getattr__(self, name):
            def call(*_a, **_k):
                held.append((name, session._lock.locked()))
                return self if name == "get_component" else {}

            return call

    monkeypatch.setattr(session, "_session", Recording())
    session.create_client("sqs")
    session.get_available_services()
    session.get_service_model("sqs")
    session.get_paginator_model("sqs")
    session.load_service_model("sqs", "service-2")
    session.load_data("endpoints")

    assert held and all(locked for _name, locked in held), held


def test_concurrent_lanes_build_clients_and_read_models_together(cold_memos):
    errors = []

    def lane(port: int) -> None:
        try:
            one = BotocoreCaller(f"http://127.0.0.1:{port}", "us-east-1", CREDS)
            for service in ("dynamodb", "sqs", "lambda", "apigateway", "s3"):
                assert one._client(service, "us-east-1").meta.endpoint_url.endswith(f":{port}")
                assert caller_module._has_op(
                    service, caller_module._service_model(service).operation_names[0]
                )
        except Exception as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [threading.Thread(target=lane, args=(4000 + i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
