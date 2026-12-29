"""The emulator caller: botocore builds, signs and sends every step to the emulator endpoint.

botocore resolves the endpoint and host for the step's operation; the wire fidelity test's recorded
query, headers and body then replace what it serialized, and checksums, signing and the send stay
botocore's own. Every request goes to the endpoint's authority, without model host prefixes, and
only a request that got no response at all is resent.
"""

import hashlib
import logging
import re
import threading
import time
from collections import defaultdict
from collections.abc import Iterable
from functools import cache
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

import botocore
import botocore.session
from botocore.auth import S3SigV4Auth, S3SigV4QueryAuth, SigV4Auth, SigV4QueryAuth
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import (
    ClientError,
    ConnectTimeoutError,
    EndpointConnectionError,
)
from botocore.handlers import S3_SIGNING_NAMES, set_operation_specific_signer

from fidelity_tests_runner.botocore_sessions import CLIENTS, MODELS, ClientFactory
from fidelity_tests_runner.egress import permits
from fidelity_tests_runner.published import OwnHosts
from fidelity_tests_runner.target import (
    assert_tls_verification_permitted,
    bearer_free_config,
    fit_to_emulator,
    require_loopback,
)
from fidelity_tests_runner.trust import emulator_tls

from .auth import PRESIGNED_MODES, auth_defect, query_auth_params, redact_query_auth, step_auth
from .encoding import decode_content_encoding, encode_request_body, parse_response_body

logger = logging.getLogger("fidelity_tests_runner.wire.caller")

#: The account ``{{account}}`` resolves to on an emulator.
EMULATOR_ACCOUNT = "0" * 12

#: Per-request budget, in seconds, when the owner sets none.
DEFAULT_REQUEST_TIMEOUT = 30

_REGION_RE = re.compile(r"\A[a-z0-9-]{1,64}\Z")


#: Success-only memos: caching a transient failure would pin a wrong answer for the process.
_REGION_AVAILABILITY: dict[tuple[str, str], bool] = {}


def assert_region_is_a_region(region: str) -> None:
    """Refuse a region that is not a region name: it is interpolated into the request host."""
    if not _REGION_RE.match(region or ""):
        raise ValueError(f"refusing region {region!r}: only a region name may appear here")


def _region_is_available(service: str, region: str) -> bool | None:
    """Whether botocore's endpoint data positively places ``service`` in ``region``.

    ``None`` when the data cannot be read. Keyed through the service model's endpoint prefix,
    because prefixes collide with other services' tokens (``tax`` vs ``taxsettings``).
    """
    if (service, region) in _REGION_AVAILABILITY:
        return _REGION_AVAILABILITY[(service, region)]
    try:
        if service not in MODELS.get_available_services():
            answer = False
        else:
            prefix = MODELS.get_service_model(service).endpoint_prefix
            partitions = MODELS.load_data("endpoints")["partitions"]
            aws = next(p for p in partitions if p["partition"] == "aws")
            entry = aws["services"].get(prefix)
            if entry is None:
                answer = False
            elif not entry.get("isRegionalized", True):
                answer = True
            else:
                answer = region in entry.get("endpoints", {})
    except Exception:
        logger.exception("endpoint data lookup failed for %s/%s", service, region)
        return None
    _REGION_AVAILABILITY[(service, region)] = answer
    return answer


def effective_region(
    service: str, target_region: str, declared_region: str | None, *, locked: bool = False
) -> str:
    """The region a step is addressed and signed for: the target's, unless the service is absent.

    Only a service positively shown to be missing from the target region, or a step the test
    declares ``region_locked``, keeps its recorded region, so a region-confused target stays
    detectable everywhere else. botocore's endpoint data lists some control planes in regions
    that refuse them (ECR Public, CloudFront-scope WAF, Health), so only the test can say so.
    """
    if not declared_region or declared_region == target_region:
        return target_region
    if locked:
        return declared_region
    return target_region if _region_is_available(service, target_region) else declared_region


class StepResponse:
    """A step's response as received; ``error_code`` is botocore's reading of an error's code."""

    __slots__ = ("status", "body", "headers", "transport_error", "error_code")

    def __init__(
        self,
        status: int | None,
        body,
        headers: dict[str, str],
        transport_error: str | None,
        error_code: str | None = None,
    ):
        self.status = status
        self.body = body
        self.headers = headers
        self.transport_error = transport_error
        self.error_code = error_code


#: Waits, in seconds, before resending an emulator step whose request got no response at all.
#: Any HTTP response is the answer being graded, so only these failures are resent.
TRANSPORT_RETRY_WAITS = (0.5, 1.0)

#: Failures where the request never reached the emulator: the connection was refused or timed
#: out connecting. A read timeout or a connection closed before the status line is absent: the
#: emulator may already have the request, and resending a mutating call could apply it twice.
_NO_RESPONSE = (EndpointConnectionError, ConnectTimeoutError)

#: Headers botocore computes for the request it sends; a recorded value would contradict them.
_BOTOCORE_OWNED = re.compile(
    r"^(authorization|host|content-length|content-md5|expect|transfer-encoding|user-agent"
    r"|x-amz-date|x-amz-security-token|x-amz-content-sha256|x-amz-decoded-content-length"
    r"|x-amz-trailer|x-amz-sdk-checksum-algorithm|x-amz-checksum-[a-z0-9]+|amz-sdk-[a-z-]+"
    r"|x-amz-region-set|x-amz-user-agent)$",
    re.IGNORECASE,
)


class RefusedRequest(ValueError):
    """A request that would leave the endpoint: never sent, and never graded as a response."""


class UnknownService(ValueError):
    """A step names a service and operation no botocore model defines."""


@cache
def _service_index() -> dict[str, frozenset[str]]:
    """Every name a wire fidelity test may use for a service: client name, endpoint, signing name.

    Read once from a session of its own, so every service's model is not kept for the process.
    """
    loader = botocore.session.get_session().get_component("data_loader")
    index: dict[str, set[str]] = defaultdict(set)
    for name in loader.list_available_services("service-2"):
        meta = loader.load_service_model(name, "service-2")["metadata"]
        for token in (name, meta.get("endpointPrefix"), meta.get("signingName")):
            if token:
                index[token].add(name)
    return {k: frozenset(v) for k, v in index.items()}


@cache
def _service_model(name: str):
    return MODELS.get_service_model(name)


@cache
def _request_uri(name: str, operation: str) -> str:
    """The operation's URI template, read from ``MODELS``: a client's session rewrites its own.

    ``remove_bucket_from_url_paths_from_model`` edits S3's cached ``requestUri`` in place on a
    client's first call, after which the template lacks ``{Bucket}`` and a recorded path would be
    read one segment out.
    """
    operations = MODELS.load_service_model(name, "service-2")["operations"]
    http = operations.get(operation, {}).get("http", {})
    return http.get("requestUri", "/").split("?", 1)[0]


def botocore_service(token: str, operation: str, path: str, headers: dict, body) -> str:
    """The botocore client name for a step: protocol hints decide first, then the client name.

    A wire fidelity test's service token may be the client name, the endpoint prefix, the signing
    name, or the host form (``maps.geo`` for ``geo-maps``).
    """
    index = _service_index()
    variants = (token, "-".join(reversed(token.split("."))), token.replace(".", "-"))
    candidates = sorted({n for v in variants for n in index.get(v, ())})
    names = [n for n in candidates if _has_op(n, operation)]
    if len(names) > 1:
        target = _header(headers, "x-amz-target").rsplit(".", 1)[0]
        version = body.get("Version") if isinstance(body, dict) else None
        names = [
            n
            for n in names
            if (target and _service_model(n).metadata.get("targetPrefix") == target)
            or (version and _service_model(n).api_version == version)
            or _uri_matches(n, operation, path)
        ] or names
    if token in names:
        return token  # the client name itself, unless the hints name only other services
    if len(names) != 1:
        raise UnknownService(f"no single botocore service for {token}.{operation}: {names}")
    return names[0]


def client_for_step(step: dict) -> str:
    """The botocore client name replay sends a wire step with; ``UnknownService`` if none."""
    inp = step.get("input") or {}
    return botocore_service(
        step.get("service", ""),
        step.get("operation", ""),
        (inp.get("path") or "/").split("?")[0],
        inp.get("headers") or {},
        inp.get("body"),
    )


def _uri_matches(name: str, operation: str, path: str) -> bool:
    """Whether the operation's own URI template matches the recorded path (``/v2/…`` vs v1)."""
    template = _request_uri(name, operation)
    return template not in ("", "/") and _uri_values(template, path) is not None


def _has_op(name: str, operation: str) -> bool:
    return operation in _service_model(name).operation_names


def _header(headers: dict, name: str) -> str:
    return next((str(v) for k, v in (headers or {}).items() if k.lower() == name), "")


def _uri_values(request_uri: str, path: str) -> dict[str, str] | None:
    """Labels of ``requestUri`` matched against the recorded path; None if it does not match."""
    pattern, labels = "", {}
    for literal, label, greedy in re.findall(r"([^{]*)(?:\{([^}+]+)(\+)?\})?", request_uri):
        pattern += re.escape(literal)
        if label:
            group = f"g{len(labels)}"
            labels[group] = label
            pattern += f"(?P<{group}>{'.+' if greedy else '[^/]+'})"
    match = re.fullmatch(pattern, path)
    if match is None:
        return None
    return {labels[g]: unquote(v) for g, v in match.groupdict().items()}


def _endpoint_params(op_model, step: dict, body) -> dict:
    """The input members that steer endpoint and host, recovered from the recorded request.

    URI labels (so botocore can render, and S3 can address, the path), host labels and endpoint
    context params. The rest of the request is the wire fidelity test's own, substituted later.
    """
    shape = op_model.input_shape
    if shape is None:
        return {}
    inp = step["input"]
    path, _, query = inp.get("path", "/").partition("?")
    uri = _uri_values(_request_uri(op_model.service_model.service_name, op_model.name), path) or {}
    queries = dict(parse_qsl(query, keep_blank_values=True))
    context = {p.member_name for p in op_model.context_parameters}
    # Members an endpoint expression reads (`keys(RequestItems)` for DynamoDB's account endpoints).
    for spec in (op_model.operation_context_parameters or {}).values():
        context |= set(re.findall(r"[A-Za-z_]\w*", spec.get("path", ""))) & set(shape.members)
    params: dict = {}
    declared = _declared_checksum(op_model, inp["checksum"]) if inp.get("checksum") else None
    authored = checksums_as_authored(step)
    for member, member_shape in shape.members.items():
        ser = member_shape.serialization or {}
        where, name = ser.get("location"), ser.get("name", member)
        # A declared checksum is botocore's to compute, so no recorded value is passed through.
        caller_checksum = not declared and where == "header" and _is_checksum_header(name)
        # An authored algorithm is a recorded header: as the member, botocore would compute it
        # and refuse a value it does not list (MD4) before sending.
        if caller_checksum and authored and name.lower() == "x-amz-sdk-checksum-algorithm":
            caller_checksum = False
        if (
            where != "uri"
            and not ser.get("hostLabel")
            and member not in context
            and not caller_checksum
        ):
            continue
        if where == "uri":
            value = uri.get(name)
        elif where == "header":
            value = _header(inp.get("headers") or {}, name.lower()) or None
        elif where == "querystring":
            value = queries.get(name)
        else:
            value = body.get(name, body.get(member)) if isinstance(body, dict) else None
        if value is not None:
            params[member] = value
        elif where == "uri":
            params[member] = "x"  # renders the template; the recorded path is kept instead
    if declared:
        member, algorithm = declared
        params[member] = algorithm  # botocore resolves, validates and computes this algorithm
    return params


def checksums_as_authored(step: dict) -> bool:
    """Whether the step's checksum headers go out as authored, and none of botocore's.

    ``input.checksum_headers`` ``authored`` says so, and a CORS preflight (``OPTIONS``) carries
    no operation's checksums.
    """
    inp = step.get("input") or {}
    return inp.get("checksum_headers") == "authored" or inp.get("method") == "OPTIONS"


def _is_authored_checksum(name: str) -> bool:
    """A request checksum, checksum algorithm or Content-MD5 header."""
    low = name.lower()
    return low in ("content-md5", "x-amz-sdk-checksum-algorithm") or low.startswith(
        "x-amz-checksum-"
    )


def _requires_checksum(op_model) -> bool:
    """Whether the operation's model requires a request checksum (or Content-MD5)."""
    flexible = op_model.http_checksum or {}
    return bool(op_model.http_checksum_required or flexible.get("requestChecksumRequired"))


def _is_checksum_header(name: str) -> bool:
    """A modelled checksum header: passed as a parameter so botocore keeps the caller's value."""
    return name.lower().startswith(
        ("x-amz-checksum-", "x-amz-sdk-checksum-algorithm", "content-md5")
    )


class BotocoreCaller:
    """Fires steps through botocore at the emulator at ``endpoint``, a loopback URL.

    ``own_hosts`` are the emulator's documented own hosts (``published.OwnHosts.of``). Clients
    are built from ``session``, the process's shared ``CLIENTS`` by default; each keeps its own
    region and keys.
    """

    def __init__(
        self,
        endpoint: str,
        region: str,
        credentials: Credentials,
        *,
        verify_ssl: bool | str = True,
        timeout: float = DEFAULT_REQUEST_TIMEOUT,
        session: ClientFactory | None = None,
        own_hosts: Iterable[str] | str | None = None,
    ):
        require_loopback(endpoint)
        assert_tls_verification_permitted(endpoint, verify_ssl)
        self.endpoint = endpoint.rstrip("/")
        #: The hosts a customer of the emulator reaches it at (``published``).
        self.own_hosts = OwnHosts.of(self.endpoint, own_hosts)
        self.region = region
        self.credentials = credentials
        self.timeout = timeout
        self._verify_ssl = verify_ssl
        self._session = session if session is not None else CLIENTS
        #: ``(service, region) -> (verify, client)``: rebuilt when the trust changes.
        self._clients: dict[tuple[str, str], tuple[bool | str, object]] = {}
        self._lock = threading.Lock()
        self._current = threading.local()
        self._hooked: dict[int, set[str]] = {}
        # An emulator is reached at its endpoint host exactly: a glued model prefix
        # (`stream-localhost`) names a host only some DNS setups resolve, and emulators route on
        # the signing name, X-Amz-Target and path.
        self._config = Config(
            retries={"mode": "standard", "total_max_attempts": 1},
            inject_host_prefix=False,
            connect_timeout=timeout,
            read_timeout=timeout,
            parameter_validation=False,
        )

    def _verified(self) -> bool | str:
        """TLS verification for the endpoint: the CA it publishes now (``trust``)."""
        return emulator_tls(self.endpoint, self._verify_ssl)[0]

    def _client_config(self, service: str) -> Config:
        no_bearer = bearer_free_config(service)
        return self._config.merge(no_bearer) if no_bearer is not None else self._config

    def client(self, service: str):
        """The caller's client for ``service`` in its region, for runner setup outside any step."""
        return self._client(service, self.region)

    def _client(self, service: str, region: str):
        verify = self._verified()  # outside the lock: a first handshake may take a while
        with self._lock:
            # A restarted emulator publishes a new CA; its client is replaced by one trusting it.
            key = (service, region)
            if key not in self._clients or self._clients[key][0] != verify:
                client = self._session.create_client(
                    service,
                    region_name=region,
                    endpoint_url=self.endpoint,
                    verify=verify,
                    config=self._client_config(service),
                    aws_access_key_id=self.credentials.access_key,
                    aws_secret_access_key=self.credentials.secret_key,
                    aws_session_token=self.credentials.token,
                )
                fit_to_emulator(client, self.endpoint)
                self._observe(client)
                self._sign_per_step(client)
                if key in self._clients:  # closing drops its idle connections; one in use finishes
                    old = self._clients[key][1]
                    self._hooked.pop(id(old), None)
                    old.close()
                self._clients[key] = (verify, client)
            return self._clients[key][1]

    def _observe(self, client) -> None:
        """Record each response exactly as received, before any botocore handler reinterprets it.

        botocore's S3 handlers rewrite a 200 holding an error into a 500 ahead of every other
        ``before-parse`` handler, so the graded status is taken from the HTTP session itself.
        ``_endpoint.http_session`` is private botocore API; observing it changes nothing sent.
        """
        session = client._endpoint.http_session
        send = session.send

        def observed(request):
            substitution = getattr(self._current, "substitution", None)
            if substitution is not None:
                substitution.captured.clear()  # an attempt that fails in transport left no response
            response = send(request)
            if substitution is not None:
                substitution.received(response)
            return response

        session.send = observed

    def _sign_per_step(self, client) -> None:
        """Sign each request as its step's ``input.auth`` says, through the client's own signer.

        ``_request_signer`` is private botocore API; a step without ``input.auth`` keeps
        botocore's own signer.
        """
        signer = client._request_signer
        sign = signer.sign

        def signed(operation_name, request, *args, **kwargs):
            substitution = getattr(self._current, "substitution", None)
            if substitution is None:
                return sign(operation_name, request, *args, **kwargs)
            return substitution.sign(sign, operation_name, request, *args, **kwargs)

        signer.sign = signed
        get_auth = signer.get_auth_instance

        def auth_instance(signing_name, region_name, signature_version=None, *args, **kwargs):
            auth = get_auth(signing_name, region_name, signature_version, *args, **kwargs)
            substitution = getattr(self._current, "substitution", None)
            if substitution is None or not substitution.latin1_values:
                return auth
            wire = _wire_bytes_signer(auth, signature_version or signer._signature_version)
            substitution.signed_utf8 = wire is auth
            return wire

        signer.get_auth_instance = auth_instance
        # Last, after botocore's own parameter handlers have set what a presign would not send.
        client.meta.events.register_last(
            "before-parameter-build", self._on("before_parameter_build")
        )

    def _choose_signer(self, signing_name=None, signature_version=None, context=None, **_kw):
        """The signer for the step's ``input.auth``; a ``sigv4`` step keeps botocore's choice.

        A ``presigned-query`` step takes botocore's operation signer in the query, never the
        SigV2 query signature botocore defaults an S3 presign to; ``presigned-query-sigv2`` takes
        exactly that one.
        """
        substitution = getattr(self._current, "substitution", None)
        auth = step_auth(substitution.step) if substitution is not None else "sigv4"
        if auth == "unsigned":
            return botocore.UNSIGNED
        if auth == "presigned-query-sigv2":
            return "s3"  # presigned as "s3-query": SigV2 in the query (HmacV1QueryAuth)
        if auth == "presigned-query":
            chosen = set_operation_specific_signer(context or {}, signing_name)
            if isinstance(chosen, str) and chosen.startswith("v4-s3express"):
                return None  # botocore's S3 Express chain, as a sigv4 step takes it
            return chosen or signature_version
        return None

    def _hook(self, client, operation: str) -> None:
        """Register the substitution on the operation's own events, once per client.

        botocore runs an operation's specific handlers before generic ones, and its own
        customizations (EC2's presigned CopySnapshot URL, S3's Content-MD5) must see the recorded
        request, so ours goes first on the specific event.
        """
        with self._lock:
            hooked = self._hooked.setdefault(id(client), set())
            if operation in hooked:
                return
            events = client.meta.events
            sid = client.meta.service_model.service_id.hyphenize()
            events.register_first(f"before-call.{sid}.{operation}", self._on("before_call"))
            events.register(f"before-send.{sid}.{operation}", self._on("before_send"))
            events.register_first(f"choose-signer.{sid}.{operation}", self._choose_signer)
            hooked.add(operation)

    def _on(self, name: str):
        """A client-wide handler that acts for the step this thread is firing, if any."""

        def handler(**kwargs):
            substitution = getattr(self._current, "substitution", None)
            if substitution is not None:
                getattr(substitution, name)(**kwargs)

        handler.__name__ = f"wire_{name}"
        return handler

    def fire(self, token: str, step: dict, body) -> StepResponse:
        """Send ``step`` with ``body`` and return the response as received.

        One send, resent only when no response arrived; every response is graded as it came. A
        5xx or 429 is the emulator's answer, and resending would re-run a mutating call.
        """
        declared = step.get("region")
        if declared is not None:
            assert_region_is_a_region(declared)
        inp = step["input"]
        try:
            service = botocore_service(
                token,
                step["operation"],
                inp.get("path", "/").split("?")[0],
                inp.get("headers") or {},
                body,
            )
        except UnknownService as exc:
            return StepResponse(None, None, {}, str(exc))
        region = effective_region(
            service, self.region, declared, locked=bool(step.get("region_locked"))
        )
        assert_region_is_a_region(region)  # interpolated into the host botocore signs
        client = self._client(service, region)
        self._hook(client, step["operation"])
        op_model = client.meta.service_model.operation_model(step["operation"])
        response, unanswered = self._attempt(client, op_model, step, body)
        for wait in TRANSPORT_RETRY_WAITS:
            if not unanswered:
                break
            time.sleep(wait)
            response, unanswered = self._attempt(client, op_model, step, body)
        return response

    def _attempt(self, client, op_model, step: dict, body) -> tuple[StepResponse, bool]:
        """The step's response, and whether it failed with no response received at all."""
        captured: dict = {}
        error_code = None
        own = self.own_hosts.entries
        self._current.substitution = _Substitution(
            self.endpoint, step, body, op_model, captured, own
        )
        try:
            client._make_api_call(step["operation"], _endpoint_params(op_model, step, body))
        except ClientError as exc:
            # The raw response is graded; botocore's code is what an SDK caller branches on.
            code = (exc.response.get("Error") or {}).get("Code")
            error_code = str(code) if code else None
        except RefusedRequest as exc:
            # Redacted in place, so a refusal's own type (a guard's denial) still reaches callers.
            if (redacted := redact_query_auth(str(exc))) != str(exc):
                exc.args = (redacted,)
            raise
        except Exception as exc:  # a response botocore cannot parse is still graded raw
            if "status" not in captured:
                # botocore names the request URL, which a presigned step signs in its query.
                reason = redact_query_auth(f"{type(exc).__name__}: {exc}")
                error = StepResponse(None, None, {}, reason)
                return error, isinstance(exc, _NO_RESPONSE)
        finally:
            self._current.substitution = None
        if "status" not in captured:
            reason = redact_query_auth(str(captured.get("error", "no response")))
            return StepResponse(None, None, {}, reason), False
        headers = captured["headers"]
        raw = decode_content_encoding(captured["body"], headers)
        body = parse_response_body(raw, headers)
        return StepResponse(captured["status"], body, headers, None, error_code), False


class _Substitution:
    """The botocore event handlers that put the recorded request in and take the response out."""

    def __init__(self, endpoint, step, body, op_model, captured, own=()):
        self.endpoint = endpoint
        #: The emulator's documented own hosts, which botocore may address (S3 Control's account).
        self.own = own
        self.step = step
        self.body = body
        self.op_model = op_model
        self.captured = captured
        #: Lower-cased recorded headers a presigned step sends outside its signature.
        self.unsigned_headers: frozenset[str] = frozenset()
        #: Lower-cased recorded headers whose non-ASCII value goes on the wire as Latin-1 bytes.
        self.latin1_values: dict[str, bytes] = {}
        #: Whether a signer that hashes header values as UTF-8 signed this step (SigV4a, S3
        #: Express): its values are then sent as the UTF-8 it signed.
        self.signed_utf8 = False

    def before_call(self, params, **_kw):
        """Recorded query, headers and body in place of botocore's; botocore's host and path."""
        inp = self.step["input"]
        rec_path, _, rec_query = inp.get("path", "/").partition("?")
        if not rec_path.startswith("/"):
            raise RefusedRequest(
                f"refusing recorded path {rec_path!r} -- a step path may not move the request off "
                "the endpoint authority"
            )
        if reason := auth_defect(self.step):
            raise RefusedRequest(reason)
        presigned = step_auth(self.step) in PRESIGNED_MODES
        if presigned:
            rec_query = _without_query_auth(rec_query, query_auth_params(self.step))
        url = urlsplit(params["url"])
        path = url.path if _same_resource(url.path, rec_path, url.hostname or "") else rec_path
        rec_query = sigv4_encoded_query(rec_query)
        params["url"] = urlunsplit((url.scheme, url.netloc, path, rec_query, ""))
        params["method"] = inp["method"]
        modelled = _modelled_headers(self.op_model)
        declared = inp.get("checksum")
        as_authored = checksums_as_authored(self.step) and not declared
        if inp["method"] == "OPTIONS" and self.body not in (None, "", {}):
            raise RefusedRequest("an OPTIONS step is a CORS preflight, which sends no body")
        recorded = {
            k: v
            for k, v in (inp.get("headers") or {}).items()
            if (
                k.lower() in modelled
                or not _BOTOCORE_OWNED.match(k)
                or (as_authored and _is_authored_checksum(k))
            )
            and not (declared and _is_flexible_checksum_header(self.op_model, k))
        }
        if as_authored:
            # Its own checksum and Content-MD5 headers, byte for byte, and none of botocore's: no
            # default CRC32, no MD5 where the model requires a checksum, no aws-chunked trailer.
            checksum_context = params.get("context", {}).get("checksum", {})
            checksum_context.pop("request_algorithm", None)
            checksum_context.pop("request_algorithm_header", None)
            if (
                _requires_checksum(self.op_model)
                and self.step.get("phase", "task") != "task"
                and not any(_is_authored_checksum(k) for k in recorded)
            ):
                # AWS refuses it, and the fixture would then run without the state it sets up.
                raise RefusedRequest(
                    f"a {self.step.get('phase')} {self.op_model.name} step whose checksum "
                    "headers are authored has no checksum or Content-MD5 and declares no "
                    "input.checksum; the operation requires one"
                )
        if presigned:
            # Signed: what the operation models and what botocore sends itself, a recorded value
            # for one of those (Content-Type, X-Amz-Target) included; the rest is not.
            signed = modelled | {k.lower() for k in params["headers"]}
            prefixes = _modelled_header_prefixes(self.op_model)
            self.unsigned_headers = frozenset(
                k.lower()
                for k in recorded
                if k.lower() not in signed and not k.lower().startswith(prefixes)
            )
        headers = {k: v for k, v in params["headers"].items() if not _is_overridden(k, recorded)}
        headers.update(recorded)
        self.latin1_values = _latin1_values(recorded)
        if declared:
            headers = _place_declared_checksum(params, headers, declared)
        params["headers"] = headers
        if isinstance(params["body"], dict) and isinstance(self.body, dict):
            # Query protocols: botocore's customizations (EC2's presigned CopySnapshot URL) read
            # the form fields, and botocore encodes them itself.
            params["body"] = {k: v for k, v in self.body.items()}
        else:
            params["body"] = encode_request_body(
                self.body,
                headers,
                self.step.get("service", ""),
                params["method"],
                shape=self.op_model.input_shape,
            )
        if presigned and params["body"] and not _s3_signed(self.op_model):
            raise RefusedRequest(
                f"a presigned-query {self.op_model.name} step sends a body, which only S3's "
                "query signature leaves unsigned"
            )

    def before_parameter_build(self, params, model, context, **_kw):
        """No response checksum mode the step does not record, presigned or sent as authored.

        botocore's presigner adds no default request checksum and no response checksum mode,
        and neither does a step whose checksum headers are authored; a mode the step records is
        its own and stays.
        """
        presigned = step_auth(self.step) in PRESIGNED_MODES
        if model.name != self.op_model.name or not (presigned or checksums_as_authored(self.step)):
            return
        if presigned:
            context["is_presign_request"] = True
        mode = (model.http_checksum or {}).get("requestValidationModeMember")
        recorded = {k.lower() for k in self.step["input"].get("headers") or {}}
        if mode and _header_name(model, mode) not in recorded:
            params.pop(mode, None)

    def sign(self, sign, operation_name, request, *args, **kwargs):
        """Sign as botocore does, or for a presigned step as its presigner does.

        A presigned step's query signature covers the operation's modelled headers; its other
        recorded headers and its body are sent outside it, as a client sends a presigned URL.
        """
        if step_auth(self.step) not in PRESIGNED_MODES or args or kwargs:
            return sign(operation_name, request, *args, **kwargs)  # botocore's own presigning
        held = {k: v for k, v in request.headers.items() if k.lower() in self.unsigned_headers}
        for name in held:
            del request.headers[name]
        data, request.data = request.data, b""
        try:
            return sign(operation_name, request, signing_type="presign-url")
        finally:
            request.data = data
            for name, value in held.items():
                request.headers[name] = value

    def before_send(self, request, **_kw):
        """Send recorded non-ASCII header values as Latin-1 where they encode, as signed over.

        Refuses a host other than the emulator's on an emulator run.
        """
        for name in list(request.headers):
            value = self.latin1_values.get(name.lower())
            if value is not None and not self.signed_utf8:
                request.headers[name] = value
        host = urlsplit(request.url).hostname or ""
        if not permits(host, self.endpoint, self.own):
            raise RefusedRequest(f"botocore addressed {host!r}, not the endpoint {self.endpoint}")

    def received(self, response):
        """The response as the wire delivered it; the last attempt's when botocore retries."""
        self.captured.update(
            status=response.status_code,
            headers={k.lower(): v for k, v in response.headers.items()},
            body=response.content or b"",
        )


class _WireBytesSigning:
    """SigV4 over the header bytes a step sends, as S3 verifies them: Latin-1, else UTF-8.

    botocore hashes the canonical request as UTF-8, which signs ``é`` as two bytes while the
    wire carries one. Each value is folded as botocore folds it (an interior tab reads as one
    space), then held as the bytes it is sent as.
    """

    def _header_value(self, value):
        folded = super()._header_value(value)
        try:
            folded.encode("latin-1")
        except UnicodeEncodeError:  # sent as UTF-8: hashed as those bytes
            return folded.encode("utf-8").decode("latin-1")
        return folded

    def string_to_sign(self, request, canonical_request):
        digest = hashlib.sha256(canonical_request.encode("latin-1")).hexdigest()
        scope = self.credential_scope(request)
        return "\n".join(["AWS4-HMAC-SHA256", request.context["timestamp"], scope, digest])


class _WireBytesSigV4(_WireBytesSigning, SigV4Auth):
    pass


class _WireBytesS3SigV4(_WireBytesSigning, S3SigV4Auth):
    pass


class _WireBytesSigV4Query(_WireBytesSigning, SigV4QueryAuth):
    pass


class _WireBytesS3SigV4Query(_WireBytesSigning, S3SigV4QueryAuth):
    pass


#: The SigV4 signers a step with a non-ASCII header value is signed with, by signature version.
_WIRE_BYTES_SIGNERS = {
    "v4": _WireBytesSigV4,
    "s3v4": _WireBytesS3SigV4,
    "v4-query": _WireBytesSigV4Query,
    "s3v4-query": _WireBytesS3SigV4Query,
}


def _wire_bytes_signer(auth, signature_version: str):
    """``auth``'s SigV4 signer over the bytes sent; any other signer (SigV4a, bearer) as it is."""
    cls = _WIRE_BYTES_SIGNERS.get(signature_version)
    if cls is None or getattr(auth, "credentials", None) is None:
        return auth
    signer = cls(auth.credentials, auth._service_name, auth._region_name)
    # botocore's CRT and pure-Python query signers name the expiry differently.
    expires = getattr(auth, "_expiration_in_seconds", None) or getattr(auth, "_expires", None)
    if expires and isinstance(signer, SigV4QueryAuth):
        signer._expires = expires
    return signer


def _latin1_values(headers: dict) -> dict[str, bytes]:
    """Each non-ASCII value Latin-1 can encode, as those bytes; any other value stays UTF-8."""
    values = {}
    for name, value in headers.items():
        if isinstance(value, str) and not value.isascii():
            try:
                values[name.lower()] = value.encode("latin-1")
            except UnicodeEncodeError:
                pass
    return values


#: The query bytes sent as recorded: SigV4's unreserved characters, an escape's ``%`` and ``+``.
_QUERY_KEPT = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~%+")


def sigv4_encoded_query(query: str) -> str:
    """The query with every other byte (``/``, ``:``, ``*``, non-ASCII UTF-8) as ``%XX``.

    botocore signs a URL's query as it stands, the form its own serializer sends, while AWS
    canonicalizes a raw ``/`` as ``%2F`` and rejects the signature. Each pair's first ``=`` and
    the ``&`` between pairs stay; existing escapes and ``+`` are kept as recorded.
    """

    def enc(text: str) -> str:
        return "".join(chr(b) if b in _QUERY_KEPT else f"%{b:02X}" for b in text.encode("utf-8"))

    pairs = []
    for pair in query.split("&"):
        key, eq, value = pair.partition("=")
        pairs.append(enc(key) + eq + enc(value))
    return "&".join(pairs)


def _without_query_auth(query: str, signature: frozenset[str]) -> str:
    """``query`` less the query-signature parameters ``signature`` names, the rest as recorded."""
    return "&".join(
        p for p in query.split("&") if p and unquote(p.partition("=")[0]) not in signature
    )


def _s3_signed(op_model) -> bool:
    """Whether botocore signs the operation with an S3 signer, whose query form is unsigned."""
    return op_model.service_model.signing_name in S3_SIGNING_NAMES


def _algorithm_member(op_model):
    """The input member naming the operation's flexible request checksum algorithm, or None."""
    member = (op_model.http_checksum or {}).get("requestAlgorithmMember")
    shape = op_model.input_shape
    return member if member and shape is not None and member in shape.members else None


def _declared_checksum(op_model, checksum: dict) -> tuple[str, str]:
    """``(algorithm member, algorithm)`` of a step's ``input.checksum``, refused unless modelled."""
    member = _algorithm_member(op_model)
    if member is None:
        raise RefusedRequest(f"input.checksum on {op_model.name}, which takes no request checksum")
    algorithms = op_model.input_shape.members[member].enum or []
    if checksum["algorithm"] not in algorithms:
        raise RefusedRequest(f"{op_model.name} models no {checksum['algorithm']} checksum")
    if checksum["in"] == "trailer" and not op_model.has_streaming_input:
        raise RefusedRequest(f"a trailer checksum on {op_model.name}, which streams no body")
    return member, checksum["algorithm"]


def _is_flexible_checksum_header(op_model, name: str) -> bool:
    """A recorded checksum value or algorithm header, which a declared checksum replaces."""
    member = _algorithm_member(op_model)
    algorithm = op_model.input_shape.members[member].serialization.get("name") if member else None
    low = name.lower()
    return low.startswith("x-amz-checksum-") or low == (algorithm or "").lower()


def _place_declared_checksum(params: dict, headers: dict, checksum: dict) -> dict:
    """Put botocore's checksum for the declared algorithm where the step declares it.

    botocore frames a trailer by exact header names, so a recorded encoding and length are
    renamed to them; a recorded ``aws-chunked`` is dropped, since botocore adds its own.
    """
    params["context"]["checksum"]["request_algorithm"]["in"] = checksum["in"]
    placed = {}
    for k, v in headers.items():
        if k.lower() == "content-encoding":
            tokens = [t.strip() for t in v.split(",") if t.strip().lower() != "aws-chunked"]
            if tokens:
                placed["Content-Encoding"] = ",".join(tokens)
        elif k.lower() == "content-length":
            placed["Content-Length"] = v
        else:
            placed[k] = v
    return placed


def _modelled_headers(op_model) -> frozenset[str]:
    """Lower-cased header names the operation's input models: API parameters, never transport."""
    shape = op_model.input_shape
    members = shape.members.values() if shape else ()
    return frozenset(
        (m.serialization.get("name") or "").lower()
        for m in members
        if (m.serialization or {}).get("location") == "header"
    )


def _header_name(op_model, member: str) -> str:
    """The lower-cased header an input member is serialized to, or ``""``."""
    serialization = op_model.input_shape.members[member].serialization or {}
    return (
        (serialization.get("name") or "").lower()
        if serialization.get("location") == "header"
        else ""
    )


def _modelled_header_prefixes(op_model) -> tuple[str, ...]:
    """Lower-cased name prefixes of the operation's header maps (S3's ``x-amz-meta-``)."""
    shape = op_model.input_shape
    members = shape.members.values() if shape else ()
    return tuple(
        m.serialization["name"].lower()
        for m in members
        if (m.serialization or {}).get("location") == "headers" and m.serialization.get("name")
    )


def _is_overridden(name: str, recorded: dict) -> bool:
    return any(name.lower() == k.lower() for k in recorded)


def _same_resource(botocore_path: str, recorded_path: str, host: str) -> bool:
    """Whether botocore's path names the recorded resource (S3 may move ``/b`` into the host)."""
    mine, theirs = unquote(botocore_path), unquote(recorded_path)
    if mine == theirs:
        return True
    head, _, rest = theirs.lstrip("/").partition("/")
    return bool(head) and host.startswith(f"{head}.") and mine == f"/{rest}"


def addressed_region(step: dict, target_region: str) -> str:
    """The region a step is addressed and signed in, as ``fire`` resolves it; for bindings."""
    try:
        service = client_for_step(step)
    except UnknownService:
        service = step.get("service", "")
    return effective_region(
        service, target_region, step.get("region"), locked=bool(step.get("region_locked"))
    )
