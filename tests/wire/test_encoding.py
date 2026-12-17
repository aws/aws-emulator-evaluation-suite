"""Request encoding, response decoding and XML parsing.

Binary, event-stream and CBOR bodies, and real-AWS endpoint discovery. A CBOR request body goes
out typed by the operation's input shape, as botocore sends it.
"""

import base64
import datetime as dt
import gzip
import hashlib
import json
import struct
import zlib

import botocore.session
import cbor2
import pytest
from botocore.serialize import create_serializer

from fidelity_tests_runner.wire import encoding as encoding_module
from fidelity_tests_runner.wire.encoding import (
    WIRE_BINARY_B64,
    WIRE_EVENTSTREAM,
    WIRE_LENGTH,
    WIRE_SHA256,
    decode_cbor,
    decode_content_encoding,
    decode_eventstream,
    encode_cbor,
    encode_request_body,
    looks_like_xml,
    normalize_eventstream,
    parse_response_body,
    xml_to_dict,
)


def test_json_dict():
    assert encode_request_body({"a": 1}, {}) == b'{"a": 1}'


def test_form_urlencoded():
    result = encode_request_body(
        {"Action": "ListQueues", "Version": "2012-11-05"},
        {"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert b"Action=ListQueues" in result
    assert b"Version=2012-11-05" in result


def test_empty_dict_s3():
    assert encode_request_body({}, {}, service="s3") == b""


def test_empty_dict_no_content_type():
    # Empty dict with no content-type = no body (DELETE, HEAD, GET, or unspecified)
    assert encode_request_body({}, {}) == b""


def test_empty_dict_with_json_content_type():
    # Empty dict WITH content-type means the caller intends to send a JSON body
    assert encode_request_body({}, {"Content-Type": "application/x-amz-json-1.0"}) == b"{}"


def test_bytes_passthrough():
    assert encode_request_body(b"raw", {}) == b"raw"


def test_string_body():
    assert encode_request_body("text", {}) == b"text"


def test_none_body():
    assert encode_request_body(None, {}) == b""


def test_empty_body():
    assert parse_response_body(b"", {}) == {}


def test_empty_body_with_etag():
    result = parse_response_body(b"", {"ETag": '"abc"', "x-amz-version-id": "v1"})
    assert result == {"ETag": '"abc"', "VersionId": "v1"}


def test_json_parse():
    assert parse_response_body(b'{"a": 1}', {}) == {"a": 1}


def test_json_with_xml_content_type():
    assert parse_response_body(b'{"a": 1}', {"content-type": "text/xml"}) == {"a": 1}


def test_xml_parse():
    raw = b"<Error><Code>NoSuchBucket</Code></Error>"
    assert parse_response_body(raw, {}) == {"Error": {"Code": "NoSuchBucket"}}


def test_xml_detected_by_bytes():
    raw = b"<Root><A>1</A></Root>"
    for ct in ("application/json", "text/html", ""):
        result = parse_response_body(raw, {"content-type": ct})
        assert result == {"Root": {"A": "1"}}


def test_unparseable_returns_text():
    assert parse_response_body(b"True", {"content-type": "application/xml"}) == "True"


@pytest.mark.parametrize(
    "raw,content_type",
    [
        (b"\x82\x01", "application/cbor"),  # a 2-item array with one item
        (
            b"\x00\x00\x00\x10\x00\x00\x00\x00garbage frame bytes",
            "application/vnd.amazon.eventstream",
        ),
        (b"\xff\xfe\x00 invalid utf-8 \x80", "application/json"),
    ],
)
def test_an_undecodable_body_degrades_to_the_digest_sentinel(raw, content_type):
    result = parse_response_body(raw, {"content-type": content_type})
    assert result == {WIRE_SHA256: hashlib.sha256(raw).hexdigest(), WIRE_LENGTH: len(raw)}


def test_xml_simple():
    assert xml_to_dict("<R><A>1</A></R>") == {"R": {"A": "1"}}


def test_xml_duplicate_siblings_list():
    result = xml_to_dict("<R><member><K>a</K></member><member><K>b</K></member></R>")
    assert result == {"R": {"member": [{"K": "a"}, {"K": "b"}]}}


def test_xml_namespace_stripped():
    result = xml_to_dict('<R xmlns="http://example.com"><A>x</A></R>')
    assert result == {"R": {"A": "x"}}


def test_xml_leaf_trimmed():
    result = xml_to_dict("<R><V>\n   \n</V></R>")
    assert result == {"R": {"V": ""}}


def test_xml_self_closing():
    result = xml_to_dict('<R xmlns="http://s3.amazonaws.com/doc/"/>')
    assert result == {"R": ""}


def test_xml_malformed():
    assert xml_to_dict("not xml at all") is None


def test_xml_bytes():
    assert looks_like_xml(b"<Root/>") is True


def test_xml_with_whitespace():
    assert looks_like_xml(b"  \n  <Root/>") is True


def test_json_bytes():
    assert looks_like_xml(b'{"a": 1}') is False


def test_empty_bytes():
    assert looks_like_xml(b"") is False


def test_gzip_body_is_decompressed():
    assert (
        decode_content_encoding(gzip.compress(b'{"a": 1}'), {"content-encoding": "gzip"})
        == b'{"a": 1}'
    )


def test_deflate_body_is_decompressed():
    assert (
        decode_content_encoding(zlib.compress(b'{"a": 1}'), {"content-encoding": "deflate"})
        == b'{"a": 1}'
    )


def test_raw_deflate_body_is_decompressed():
    """The headerless spelling of deflate, which zlib.decompress rejects without -MAX_WBITS."""
    c = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    raw = c.compress(b'{"a": 1}') + c.flush()
    assert decode_content_encoding(raw, {"content-encoding": "deflate"}) == b'{"a": 1}'


def test_gzip_header_over_uncompressed_body_falls_through():
    """Real DynamoDB labels some plain JSON error bodies ``Content-Encoding: gzip``."""
    plain = b'{"__type": "com.amazon.coral.validate#ValidationException"}'
    assert decode_content_encoding(plain, {"content-encoding": "gzip"}) == plain


def test_a_multi_member_gzip_body_is_decompressed_whole():
    raw = gzip.compress(b'{"a": ') + gzip.compress(b"1}")
    assert decode_content_encoding(raw, {"content-encoding": "gzip"}) == b'{"a": 1}'


def test_a_truncated_gzip_body_falls_through():
    raw = gzip.compress(b'{"a": 1}')[:-6]
    assert decode_content_encoding(raw, {"content-encoding": "gzip"}) == raw


@pytest.mark.parametrize(
    "encoding, compress",
    [("gzip", gzip.compress), ("deflate", zlib.compress)],
)
def test_a_body_inflating_past_the_cap_is_graded_as_received(monkeypatch, encoding, compress):
    monkeypatch.setattr(encoding_module, "MAX_DECODED_BODY_BYTES", 1024)
    at_cap, bomb = compress(b"\0" * 1024), compress(b"\0" * 1025)
    assert decode_content_encoding(at_cap, {"content-encoding": encoding}) == b"\0" * 1024
    assert decode_content_encoding(bomb, {"content-encoding": encoding}) == bomb


def test_the_cap_bounds_what_is_inflated_not_just_what_is_returned(monkeypatch):
    """A gzip bomb is refused after inflating one byte past the cap, not after inflating it all."""
    produced = []
    real = zlib.decompressobj

    class Counting:
        def __init__(self, wbits):
            self._inner = real(wbits)

        def decompress(self, data, max_length=0):
            out = self._inner.decompress(data, max_length)
            produced.append(len(out))
            return out

        def __getattr__(self, name):
            return getattr(self._inner, name)

    monkeypatch.setattr(encoding_module.zlib, "decompressobj", Counting)
    bomb = gzip.compress(b"\0" * (200 * 1024 * 1024))
    assert decode_content_encoding(bomb, {"content-encoding": "gzip"}) == bomb
    assert sum(produced) == encoding_module.MAX_DECODED_BODY_BYTES + 1


def test_identity_and_absent_encoding_are_passthrough():
    assert decode_content_encoding(b"abc", {"content-encoding": "identity"}) == b"abc"
    assert decode_content_encoding(b"abc", {}) == b"abc"


def test_unmodelled_encoding_is_passthrough_not_a_guess():
    assert decode_content_encoding(b"abc", {"content-encoding": "br"}) == b"abc"


def test_empty_body_with_an_encoding_header():
    assert decode_content_encoding(b"", {"content-encoding": "gzip"}) == b""


@pytest.mark.parametrize(
    "raw",
    [b"\x00" * 64, b"\n/\n Amazon Ember Bold\x12\x0b13056-13311", b"\xff\xd8\xff"],
)
def test_an_octet_stream_body_that_is_not_text_grades_by_digest(raw):
    parsed = parse_response_body(raw, {"Content-Type": "application/octet-stream"})
    assert parsed == {WIRE_SHA256: hashlib.sha256(raw).hexdigest(), WIRE_LENGTH: len(raw)}


def test_an_octet_stream_json_export_is_parsed():
    raw = b'{"openapi": "3.0.1", "paths": {}}'
    assert parse_response_body(raw, {"Content-Type": "application/octet-stream"}) == {
        "openapi": "3.0.1",
        "paths": {},
    }


def test_octet_stream_text_stays_text():
    raw = b"function handler(event) {\n\treturn event.request;\n}\r\n"
    assert parse_response_body(raw, {"Content-Type": "application/octet-stream"}) == raw.decode()


def test_encode_binary_sentinel_roundtrips_bytes():
    raw = bytes(range(64))
    body = {WIRE_BINARY_B64: base64.b64encode(raw).decode()}
    assert encode_request_body(body, {"Content-Type": "application/octet-stream"}) == raw


def test_encode_cbor_body():
    out = encode_request_body({"Bucket": "b", "N": 3}, {"Content-Type": "application/cbor"})
    assert decode_cbor(out) == {"Bucket": "b", "N": 3}


def test_encode_cbor_only_when_content_type_cbor():
    assert encode_request_body({"a": 1}, {}) == b'{"a": 1}'


def test_parse_cbor_response():
    raw = encode_cbor({"Status": "OK", "N": 2})
    assert parse_response_body(raw, {"content-type": "application/cbor"}) == {
        "Status": "OK",
        "N": 2,
    }


def test_a_cbor_timestamp_is_its_epoch_seconds():
    """Tag 1 carries epoch seconds; the decoded body holds that number, never a datetime."""
    raw = cbor2.dumps(
        {
            "CreationTime": cbor2.CBORTag(1, 1767225600),
            "Events": [{"At": cbor2.CBORTag(1, 1767225600.123)}],
            "Blob": b"x",
        }
    )
    body = parse_response_body(raw, {"content-type": "application/cbor"})
    assert body == {"CreationTime": 1767225600, "Events": [{"At": 1767225600.123}], "Blob": "eA=="}
    assert json.loads(json.dumps(body)) == body


def test_parse_binary_response_is_digest_sentinel():
    raw = b"opaque-object-bytes\x00\xff"
    parsed = parse_response_body(raw, {"content-type": "application/octet-stream"})
    assert parsed == {WIRE_SHA256: hashlib.sha256(raw).hexdigest(), WIRE_LENGTH: len(raw)}


def test_parse_text_response_unchanged_by_content_type():
    assert parse_response_body(b'{"a": 1}', {"content-type": "application/x-amz-json-1.1"}) == {
        "a": 1
    }


def test_parse_xml_first_byte_wins_over_missing_content_type():
    assert parse_response_body(b"<R><A>1</A></R>", {}) == {"R": {"A": "1"}}


def _es_message(event_type: str, payload: bytes) -> bytes:
    name = b":event-type"
    value = event_type.encode()
    headers = bytes([len(name)]) + name + bytes([7]) + struct.pack(">H", len(value)) + value
    total_len = 4 + 4 + 4 + len(headers) + len(payload) + 4
    prelude = struct.pack(">II", total_len, len(headers))
    prelude_crc = struct.pack(">I", zlib.crc32(prelude) & 0xFFFFFFFF)
    message = prelude + prelude_crc + headers + payload
    return message + struct.pack(">I", zlib.crc32(message) & 0xFFFFFFFF)


def test_parse_eventstream_response_is_normalized_sequence():
    raw = (
        _es_message("messageStart", b"{}")
        + _es_message("contentBlockDelta", b'{"delta": 1}')
        + _es_message("contentBlockDelta", b'{"delta": 2}')
        + _es_message("messageStop", b'{"stopReason": "end"}')
    )
    parsed = parse_response_body(raw, {"content-type": "application/vnd.amazon.eventstream"})
    assert parsed == {
        WIRE_EVENTSTREAM: [
            {"type": "messageStart", "keys": []},
            {"type": "contentBlockDelta", "keys": ["delta"]},
            {"type": "messageStop", "keys": ["stopReason"]},
        ]
    }


def test_eventstream_normalize_is_run_count_stable():
    short = _es_message("s", b"{}") + _es_message("d", b'{"x":1}') + _es_message("e", b"{}")
    long = (
        _es_message("s", b"{}")
        + _es_message("d", b'{"x":1}')
        + _es_message("d", b'{"x":2}')
        + _es_message("e", b"{}")
    )
    a = normalize_eventstream(decode_eventstream(short))
    b = normalize_eventstream(decode_eventstream(long))
    assert a == b


def test_a_binary_body_grades_by_sha256_and_length():
    raw = bytes(range(200))
    replay = parse_response_body(raw, {"content-type": "application/octet-stream"})
    assert replay[WIRE_SHA256] == hashlib.sha256(raw).hexdigest()
    assert replay[WIRE_LENGTH] == len(raw)


CBOR_HEADERS = {"Content-Type": "application/cbor", "Smithy-Protocol": "rpc-v2-cbor"}
YAML = b"static_resources:\n  listeners: []\n"
ARCHIVE = bytes(range(256))
ROLE = "arn:aws:iam::123456789012:role/proxy"


def _op(service: str, operation: str):
    return botocore.session.get_session().get_service_model(service).operation_model(operation)


def _botocore_body(op, params: dict) -> bytes:
    """The request body botocore's own rpcv2Cbor serializer writes for ``params``."""
    return create_serializer("smithy-rpc-v2-cbor").serialize_to_request(params, op)["body"]


CREATE_PROXY = {
    "name": "sim2real-px",
    "type": "envoy",
    "proxyVersion": "1.0",
    "roleArn": ROLE,
    "configuration": {
        "configurationFile": {"configurationBytes": YAML},
        "configurationArchive": {"configurationBytes": ARCHIVE},
    },
    "networkConfiguration": {
        "ipConfiguration": {
            "ipAddressingConfiguration": {
                "ipv4Addressability": "internal",
                "ipv6Addressability": "off",
            }
        },
        "vpcConfiguration": {
            "subnets": [{"subnetId": "subnet-1"}, {"subnetId": "subnet-2"}],
            "securityGroups": [{"securityGroupId": "sg-1"}],
        },
    },
    "tags": {"k": "v"},
}


@pytest.mark.parametrize(
    "service,operation,params",
    [
        ("elb-proxy", "CreateProxy", CREATE_PROXY),
        (
            "elb-proxy",
            "UpdateProxyConfiguration",
            {"proxyIdentifier": "arn:p", "configurationFile": {"configurationBytes": YAML}},
        ),
        (
            "partnercentral-marketing",
            "UpdateCampaignAsset",
            {
                "Catalog": "Sandbox",
                "CampaignIdentifier": "camp-0123456789abc",
                "CampaignAssetIdentifier": "ast-0123456789abc",
                "ScheduledSendAt": dt.datetime(2026, 12, 24, 9, 30, tzinfo=dt.UTC),
            },
        ),
        (
            "partnercentral-marketing",
            "UpdateCampaignAsset",
            {
                "Catalog": "Sandbox",
                "CampaignIdentifier": "camp-0123456789abc",
                "CampaignAssetIdentifier": "ast-0123456789abc",
                "ScheduledSendAt": dt.datetime(2026, 12, 24, 9, 30, 0, 250000, tzinfo=dt.UTC),
            },
        ),
    ],
    ids=["create-proxy", "update-proxy-configuration", "scheduled-send", "fractional-send"],
)
def test_a_recorded_body_encodes_to_what_botocore_sent(service, operation, params):
    op = _op(service, operation)
    sent = _botocore_body(op, params)
    recorded = decode_cbor(sent)  # the JSON-shaped body a fixture records
    ours = encode_request_body(recorded, CBOR_HEADERS, service, "POST", shape=op.input_shape)
    assert ours == sent
    assert cbor2.loads(encode_cbor(recorded)) != cbor2.loads(sent)  # untyped, it differs


def test_blobs_are_byte_strings_and_timestamps_are_tag_1():
    blob = _op("elb-proxy", "UpdateProxyConfiguration").input_shape
    body = {"configurationFile": {"configurationBytes": base64.b64encode(YAML).decode()}}
    assert cbor2.loads(encode_cbor(body, blob))["configurationFile"]["configurationBytes"] == YAML
    stamp = _op("partnercentral-marketing", "UpdateCampaignAsset").input_shape
    cases = [
        (1798104600, 1798104600),
        (1798104600.0, 1798104600),
        (1798104600.25, 1798104600.25),
        ("2026-12-24T09:30:00Z", 1798104600),
        ("2026-12-24T09:30:00", 1798104600),
    ]
    for value, epoch in cases:
        expected = cbor2.dumps({"ScheduledSendAt": cbor2.CBORTag(1, epoch)})
        assert encode_cbor({"ScheduledSendAt": value}, stamp) == expected, value


def test_a_value_its_type_cannot_hold_and_an_unmodelled_member_go_as_written():
    shape = _op("elb-proxy", "UpdateProxyConfiguration").input_shape
    body = {"configurationFile": {"configurationBytes": "not base64!"}, "extra": "x"}
    assert cbor2.loads(encode_cbor(body, shape)) == body
    stamp = _op("partnercentral-marketing", "UpdateCampaignAsset").input_shape
    assert cbor2.loads(encode_cbor({"ScheduledSendAt": "tomorrow"}, stamp)) == {
        "ScheduledSendAt": "tomorrow"
    }
    assert cbor2.loads(encode_cbor({"ScheduledSendAt": True}, stamp)) == {"ScheduledSendAt": True}


def test_without_a_shape_the_body_is_encoded_as_written():
    body = {"configurationBytes": base64.b64encode(YAML).decode(), "at": 1}
    assert cbor2.loads(encode_cbor(body)) == body
