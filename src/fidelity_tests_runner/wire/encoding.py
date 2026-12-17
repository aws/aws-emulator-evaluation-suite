"""Request encoding and response decoding for fixture bodies.

Text bodies are parsed by their bytes, not their Content-Type, because emulators mislabel them.
Three non-text classes use fixture sentinels: a binary request replays from
``__wire_binary_b64__`` and a binary response grades by ``{__wire_sha256__, __wire_length__}``;
an event stream grades by its event-type sequence; CBOR is graded like JSON.
"""

import base64
import hashlib
import json
import re
import zlib
from datetime import UTC, datetime
from urllib.parse import urlencode
from xml.etree import ElementTree as ET

import cbor2
from botocore.eventstream import EventStreamBuffer

WIRE_BINARY_B64 = "__wire_binary_b64__"
WIRE_SHA256 = "__wire_sha256__"
WIRE_LENGTH = "__wire_length__"
WIRE_EVENTSTREAM = "__wire_eventstream__"

_EVENTSTREAM_CT = "vnd.amazon.eventstream"
_CBOR_CT = "cbor"


class JsonNumber(float):
    """A JSON fraction or exponent number keeping its literal, so its precision is gradeable."""

    def __new__(cls, literal):
        number = super().__new__(cls, literal)
        number.literal = literal if isinstance(literal, str) else repr(float(literal))
        return number


def _is_text_content_type(content_type: str) -> bool:
    """Whether a content-type names a body the JSON/XML/query parsers can read."""
    ct = (content_type or "").lower()
    if not ct:
        return False
    if _EVENTSTREAM_CT in ct or _CBOR_CT in ct:
        return False
    return (
        "json" in ct
        or "xml" in ct
        or ct.startswith("text/")
        or "x-www-form-urlencoded" in ct
        or "application/x-amz-" in ct
    )


def _form_items(body: dict) -> list[tuple[str, object]]:
    """Form fields as the query protocol writes them: a boolean is ``true``/``false``."""
    return [(k, ("true" if v else "false") if isinstance(v, bool) else v) for k, v in body.items()]


def encode_request_body(
    body, headers: dict, service: str = "", method: str = "", shape=None
) -> bytes:
    """Encode a request body based on Content-Type, method, and service conventions.

    ``shape``, the operation's input shape, types a CBOR body's blob and timestamp members.
    """
    content_type = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            content_type = v.lower()
            break

    if isinstance(body, dict) and WIRE_BINARY_B64 in body:
        # Binary request replayed byte-exact from the captured payload.
        return base64.b64decode(body[WIRE_BINARY_B64].encode("ascii"))
    if _CBOR_CT in content_type and isinstance(body, dict):
        return encode_cbor(body, shape)
    if "x-www-form-urlencoded" in content_type and isinstance(body, dict):
        return urlencode(sorted(_form_items(body)), doseq=True).encode()
    elif isinstance(body, dict):
        # Empty dict {} with no content-type means "no body" — applies to DELETE, HEAD,
        # GET, and S3 operations where the fixture records {} as a placeholder for empty.
        if not body and (
            not content_type or service == "s3" or method.upper() in ("DELETE", "HEAD", "GET")
        ):
            return b""
        return json.dumps(body).encode()
    elif isinstance(body, bytes):
        return body
    elif isinstance(body, str):
        return body.encode()
    return b""


def looks_like_xml(raw: bytes) -> bool:
    """True when the first non-whitespace byte is '<'."""
    return raw.lstrip()[:1] == b"<"


#: Characters no text body carries; tab, newline and carriage return are text.
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _binary_digest(resp_content: bytes) -> dict:
    """The binary-body sentinel; also what an undecodable body degrades to, so it grades."""
    return {WIRE_SHA256: hashlib.sha256(resp_content).hexdigest(), WIRE_LENGTH: len(resp_content)}


#: The most a ``Content-Encoding`` body may inflate to; a target's bomb is graded as received.
MAX_DECODED_BODY_BYTES = 64 * 1024 * 1024

_GZIP_WBITS = 16 + zlib.MAX_WBITS


def decode_content_encoding(raw: bytes, resp_headers: dict) -> bytes:
    """Undo ``Content-Encoding`` when it decodes; otherwise return the bytes unchanged.

    Real DynamoDB sends some error bodies as plain JSON under ``Content-Encoding: gzip``. A body
    that would inflate past ``MAX_DECODED_BODY_BYTES`` does not decode.
    """
    encoding = (resp_headers.get("content-encoding") or "").lower().strip()
    if not raw or encoding in ("", "identity"):
        return raw
    try:
        if encoding == "gzip":
            return _inflate(raw, _GZIP_WBITS)
        if encoding == "deflate":
            # Both the zlib-wrapped and the raw-deflate spellings are seen in the wild.
            try:
                return _inflate(raw, zlib.MAX_WBITS)
            except zlib.error:
                return _inflate(raw, -zlib.MAX_WBITS)
    except (zlib.error, EOFError, _TooLarge):
        return raw
    return raw  # br / zstd / anything unmodelled: hand back the bytes rather than guess


class _TooLarge(Exception):
    """A compressed body that inflates past ``MAX_DECODED_BODY_BYTES``."""


def _inflate(raw: bytes, wbits: int) -> bytes:
    """``raw`` inflated, every gzip member in turn, never past ``MAX_DECODED_BODY_BYTES``."""
    chunks: list[bytes] = []
    total = 0
    data = raw
    while True:
        inflater = zlib.decompressobj(wbits)
        chunk = inflater.decompress(data, MAX_DECODED_BODY_BYTES + 1 - total)
        total += len(chunk)
        if total > MAX_DECODED_BODY_BYTES:
            raise _TooLarge
        if not inflater.eof:
            raise EOFError("compressed body ended before its stream did")
        chunks.append(chunk)
        # gzip members may be followed by NUL padding, which `gzip.decompress` also ignores.
        data = inflater.unused_data.lstrip(b"\0")
        if wbits != _GZIP_WBITS or not data:
            return b"".join(chunks)


def _parse_text(raw: bytes):
    """UTF-8 bytes parsed as XML or JSON, else the text itself; invalid UTF-8 grades by digest."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return _binary_digest(raw)
    if looks_like_xml(raw):
        parsed = xml_to_dict(text)
        return parsed if parsed is not None else text
    try:
        return json.loads(text, parse_float=JsonNumber)
    except ValueError:
        return text


#: The response header each field of an empty body's parsed form comes from.
HEADER_BODY_FIELDS = {"ETag": "etag", "VersionId": "x-amz-version-id"}


def header_body(resp_headers: dict) -> dict:
    """The parsed form of an empty response body: the ``HEADER_BODY_FIELDS`` its headers carry."""
    headers = {k.lower(): v for k, v in resp_headers.items()}
    return {field: headers[name] for field, name in HEADER_BODY_FIELDS.items() if name in headers}


def is_header_body(body) -> bool:
    """Whether a parsed ``body`` has the form of an empty body's (``header_body``)."""
    return isinstance(body, dict) and set(body) <= HEADER_BODY_FIELDS.keys()


def parse_response_body(resp_content: bytes, resp_headers: dict):
    """A response body as a dict, list, string or sentinel; an empty body yields header fields."""
    if not resp_content:
        return header_body(resp_headers)
    headers = {k.lower(): v for k, v in resp_headers.items()}
    content_type = (headers.get("content-type") or "").lower()
    try:
        if _EVENTSTREAM_CT in content_type:
            return {WIRE_EVENTSTREAM: normalize_eventstream(decode_eventstream(resp_content))}
        if _CBOR_CT in content_type:
            return decode_cbor(resp_content)
    except Exception:  # noqa: BLE001 - a malformed body is a mismatch, not a crash
        return _binary_digest(resp_content)
    if not content_type or _is_text_content_type(content_type):
        return _parse_text(resp_content)
    if "octet-stream" in content_type:
        return _octet_stream(resp_content)
    return _binary_digest(resp_content)


def _octet_stream(raw: bytes):
    """An octet-stream body parsed as text when it is text, else graded by digest.

    API Gateway exports documents and CloudFront returns function code as octet-stream. Bytes that
    merely decode as UTF-8, such as zeros or a protobuf glyph, carry control characters and are
    data, not text.
    """
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return _binary_digest(raw)
    if _CONTROL.search(text):
        return _binary_digest(raw)
    return _parse_text(raw)


def xml_to_dict(xml_text: str) -> dict | None:
    """AWS XML as nested dicts; repeated sibling tags become lists, as in the Rust engine."""

    def _strip_ns(tag: str) -> str:
        return tag.split("}")[-1] if "}" in tag else tag

    def _elem_to_dict(elem) -> dict | str | list:
        children = list(elem)
        if not children:
            return (elem.text or "").strip()

        result = {}
        for child in children:
            tag = _strip_ns(child.tag)
            value = _elem_to_dict(child)
            if tag in result:
                existing = result[tag]
                if isinstance(existing, list):
                    existing.append(value)
                else:
                    result[tag] = [existing, value]
            else:
                result[tag] = value
        return result

    try:
        root = ET.fromstring(xml_text)
        tag = _strip_ns(root.tag)
        inner = _elem_to_dict(root)
        return {tag: inner}
    except ET.ParseError:
        return None


def decode_cbor(raw: bytes):
    """Decode a CBOR body to a JSON-shaped value: blobs as base64, timestamps as epoch seconds."""
    return _json_shaped(cbor2.loads(raw))


def encode_cbor(value, shape=None) -> bytes:
    """CBOR for a JSON-shaped body, its blob and timestamp members typed by ``shape``."""
    return cbor2.dumps(_cbor_typed(value, shape))


def _cbor_typed(value, shape):
    """``value`` with each blob member a byte string and each timestamp member tag 1, by shape.

    A blob that is not base64 or a timestamp that is no epoch or ISO 8601 date goes as written.
    """
    if shape is None or value is None:
        return value
    kind = shape.type_name
    if kind == "blob" and isinstance(value, str):
        try:
            return base64.b64decode(value, validate=True)
        except ValueError:
            return value
    if kind == "timestamp":
        return _epoch_tag(value)
    if kind == "structure" and isinstance(value, dict):
        return {k: _cbor_typed(v, shape.members.get(k)) for k, v in value.items()}
    if kind == "list" and isinstance(value, list):
        return [_cbor_typed(v, shape.member) for v in value]
    if kind == "map" and isinstance(value, dict):
        return {k: _cbor_typed(v, shape.value) for k, v in value.items()}
    return value


def _epoch_tag(value):
    """A timestamp as CBOR tag 1 over epoch seconds, an integer when it has no fraction."""
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return value
        value = (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).timestamp()
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return value
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return cbor2.CBORTag(1, value)


def _json_shaped(value):
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    if isinstance(value, datetime):
        seconds = round(value.timestamp(), 6)
        return int(seconds) if seconds.is_integer() else seconds
    if isinstance(value, dict):
        return {k: _json_shaped(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_shaped(v) for v in value]
    return value


def decode_eventstream(raw: bytes) -> list[dict]:
    """Decode framed event-stream bytes into ``[{"type", "keys"}]`` descriptors."""
    buffer = EventStreamBuffer()
    buffer.add_data(raw)
    messages = []
    for message in buffer:
        headers = message.headers or {}
        etype = (
            headers.get(":event-type")
            or headers.get(":exception-type")
            or headers.get(":message-type")
            or ""
        )
        keys: list[str] = []
        try:
            payload = json.loads(message.payload.decode("utf-8"))
            if isinstance(payload, dict):
                keys = sorted(payload.keys())
        except (ValueError, UnicodeDecodeError, AttributeError):
            pass
        messages.append({"type": etype, "keys": keys})
    return messages


def normalize_eventstream(messages: list[dict]) -> list[dict]:
    """Collapse consecutive same-type frames into one entry per run (union keys)."""
    collapsed: list[dict] = []
    for msg in messages:
        if collapsed and collapsed[-1]["type"] == msg["type"]:
            collapsed[-1]["keys"] = sorted(set(collapsed[-1]["keys"]) | set(msg["keys"]))
        else:
            collapsed.append({"type": msg["type"], "keys": list(msg["keys"])})
    return collapsed
