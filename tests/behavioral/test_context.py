"""A test's client sends each request where the customer's SDK sends it, and one aimed at a host
the emulator does not serve fails the test before it is sent; a tool gets no S3 Control endpoint;
``endpoint_url`` dials a published RTMP(S) ingest address; a tool's environment points at the
emulator; every teardown runs unless a failed one holds those registered before it, and one is
called again while a dependency is still releasing; a test cannot read which target it runs
against."""

import logging
import types
from urllib.parse import urlsplit

import pytest
from botocore.exceptions import ClientError

from fidelity_tests_runner.behavioral import context as context_module
from fidelity_tests_runner.behavioral import run as run_module
from fidelity_tests_runner.behavioral.context import (
    FIXED_CREDS,
    TEARDOWN_RETRY_WINDOW_S,
    TRANSIENT_TEARDOWN_CODES,
    CapabilityNotOffered,
    Context,
)
from fidelity_tests_runner.behavioral.harness import DEFAULT_CLEANUP_TIMEOUT_S, VERDICT_FAILED
from fidelity_tests_runner.published import PublishedUrlRejected
from fidelity_tests_runner.target import EndpointRefused, assert_tls_verification_permitted

ENDPOINT = "http://127.0.0.1:9"
ACCOUNT = "000000000000"


class _Captured(Exception):
    """Raised by the fake sender in place of sending a request."""


def _sender(client) -> list[str]:
    """The URLs ``client`` reaches its sender with: each raises ``_Captured`` instead of sending."""
    sent: list[str] = []

    def capture(request, **_):
        sent.append(request.url)
        raise _Captured(request.url)

    client.meta.events.register_last("before-send", capture)
    return sent


def test_a_request_to_the_endpoint_host_is_sent():
    client = Context(ENDPOINT, creds=FIXED_CREDS).client("sqs")
    sent = _sender(client)
    with pytest.raises(_Captured):
        client.list_queues()
    assert len(sent) == 1 and sent[0].startswith(f"{ENDPOINT}/")


def test_a_request_a_ruleset_aims_off_the_endpoint_fails_the_test_unsent():
    client = Context(ENDPOINT, creds=FIXED_CREDS).client("signin")
    sent = _sender(client)
    with pytest.raises(CapabilityNotOffered, match="the emulator serves no address for") as info:
        client.get_console_authorization_configuration()
    host = str(info.value).rpartition(" ")[2]
    assert host.endswith((".aws", ".amazonaws.com")), host
    assert sent == []


def test_a_name_under_an_ip_literal_fails_the_test_unsent():
    client = Context(ENDPOINT, creds=FIXED_CREDS).client("s3control")
    sent = _sender(client)
    with pytest.raises(CapabilityNotOffered, match=rf"no address for {ACCOUNT}\.127\.0\.0\.1$"):
        client.list_access_points(AccountId=ACCOUNT)
    assert sent == []


def test_a_request_to_a_documented_own_host_is_sent():
    ctx = Context(ENDPOINT, creds=FIXED_CREDS, own_hosts=["*.emu.test"])
    client = ctx.client("sqs", endpoint_url="http://sqs.emu.test:9")
    sent = _sender(client)
    with pytest.raises(_Captured):
        client.list_queues()
    assert [urlsplit(url).netloc for url in sent] == ["sqs.emu.test:9"]


def test_a_refused_request_fails_the_test_as_scored():
    def check(ctx):
        ctx.client("signin").get_console_authorization_configuration()

    result = run_module.run_check(
        lambda: Context(ENDPOINT, creds=FIXED_CREDS), "c", "g", check, timeout_s=30
    )
    assert result.verdict == VERDICT_FAILED and not result.runner_fault
    assert "the emulator serves no address for" in result.detail


def test_a_tool_gets_no_s3_control_endpoint(monkeypatch):
    monkeypatch.setenv("AWS_ENDPOINT_URL_S3_CONTROL", "https://elsewhere.example:9")
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    try:
        env = ctx.subprocess_env()
        assert "AWS_ENDPOINT_URL_S3_CONTROL" not in env
        assert env["AWS_ENDPOINT_URL"] == ENDPOINT
    finally:
        ctx.run_cleanups()


@pytest.mark.parametrize(
    ("endpoint", "published", "url"),
    [
        ("http://127.0.0.1:4566", "127.0.0.1:4935", "rtmps://127.0.0.1:4935"),
        ("http://localhost:4566", "localhost:4566", "rtmps://localhost:4566"),
    ],
)
def test_endpoint_url_gives_a_bare_host_the_scheme_the_test_names(endpoint, published, url):
    ctx = Context(endpoint, creds=FIXED_CREDS)
    assert ctx.endpoint_url(published, scheme="rtmps", aws_port=443) == url


@pytest.mark.parametrize(
    "published",
    ["rtmp://127.0.0.1:1935/app/", "rtmps://127.0.0.1:4566/app/key", "RTMPS://127.0.0.1/app/"],
)
def test_endpoint_url_uses_a_published_rtmp_url_on_an_own_host(published):
    ctx = Context("http://localhost:4566", creds=FIXED_CREDS, verify_ssl=False)
    assert ctx.endpoint_url(published) == published
    assert ctx.endpoint_url(published, websocket=True) == published


def test_endpoint_url_rejects_an_aws_ingest_host():
    ctx = Context("http://localhost:4566", creds=FIXED_CREDS)
    with pytest.raises(PublishedUrlRejected, match="needs rtmps://localhost:4566/"):
        ctx.endpoint_url("rtmps://abc.global-contribute.live-video.net:443/app/")
    with pytest.raises(PublishedUrlRejected):
        ctx.endpoint_url("abc.global-contribute.live-video.net", scheme="rtmps")


@pytest.mark.parametrize("scheme", ["ftp", "RTMPS", ""])
def test_endpoint_url_refuses_a_scheme_it_never_dials(scheme):
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    with pytest.raises(ValueError, match="scheme is not one of"):
        ctx.endpoint_url("127.0.0.1", scheme=scheme)


@pytest.mark.parametrize("endpoint", ["rtmp://10.0.0.5:1935/app/", "ws://10.0.0.5:4510"])
def test_plain_rtmp_and_ws_carry_no_certificate_to_verify(endpoint):
    assert_tls_verification_permitted(endpoint, False)


@pytest.mark.parametrize("endpoint", ["rtmps://10.0.0.5:443/app/", "wss://10.0.0.5:4510"])
def test_unverified_tls_to_a_private_address_is_refused(endpoint):
    with pytest.raises(EndpointRefused, match="loopback"):
        assert_tls_verification_permitted(endpoint, False)


def test_a_tool_environment_carries_the_cdk_template_endpoint_and_js_sdk_preload():
    ctx = Context("http://127.0.0.1:9", creds=FIXED_CREDS)
    try:
        env = ctx.subprocess_env()
        assert env["AWS_ENDPOINT_URL_S3_FOR_CLOUDFORMATION"] == "http://127.0.0.1:9"
        assert env["SAM_CLI_TELEMETRY"] == "0"
        preload = env["NODE_OPTIONS"].removeprefix('--require "').removesuffix('"')
        with open(preload, encoding="utf-8") as fh:
            assert "aws-sdk/global" in fh.read()
        assert preload.startswith(env["TMPDIR"])
    finally:
        ctx.run_cleanups()


def test_a_long_tmpdir_base_falls_back_to_tmp(monkeypatch):
    from fidelity_tests_runner.behavioral import context as context_module

    monkeypatch.setattr(context_module.tempfile, "gettempdir", lambda: "/x" * 40)
    assert context_module.socket_safe_tmp_base() == "/tmp"
    monkeypatch.setattr(context_module.tempfile, "gettempdir", lambda: "/tmp")
    assert context_module.socket_safe_tmp_base() is None


def test_every_teardown_runs_and_each_failure_is_reported():
    ctx = Context("http://127.0.0.1:9", creds=FIXED_CREDS)
    ran = []

    def fails():
        ran.append("fails")
        raise AssertionError("still deleting")

    ctx.on_cleanup(lambda: ran.append("first"))
    ctx.on_cleanup(fails)
    ctx.on_cleanup(lambda: ran.append("last"))
    with pytest.raises(RuntimeError, match="1 teardown") as info:
        ctx.run_cleanups()
    assert ran == ["last", "fails", "first"]
    assert isinstance(info.value.__cause__, AssertionError)


def test_a_failed_holding_teardown_keeps_the_ones_registered_before_it():
    ctx = Context("http://127.0.0.1:9", creds=FIXED_CREDS)
    ran = []

    def gateway_not_gone():
        ran.append("gateway")
        raise AssertionError("gateway still PENDING_CREATION")

    ctx.on_cleanup(lambda: ran.append("network"))
    ctx.on_cleanup(gateway_not_gone, holds_earlier=True)
    ctx.on_cleanup(lambda: ran.append("link"))
    with pytest.raises(RuntimeError, match="2 teardown.*not run, held by the failed teardown"):
        ctx.run_cleanups()
    assert ran == ["link", "gateway"]
    ctx.run_cleanups()  # nothing left to run


def test_a_holding_teardown_that_succeeds_holds_nothing():
    ctx = Context("http://127.0.0.1:9", creds=FIXED_CREDS)
    ran = []
    ctx.on_cleanup(lambda: ran.append("network"))
    ctx.on_cleanup(lambda: ran.append("gateway"), holds_earlier=True)
    ctx.run_cleanups()
    assert ran == ["gateway", "network"]


def _error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, "Delete")


@pytest.fixture
def clock(monkeypatch):
    """A fake clock: ``sleep`` advances ``monotonic`` and records each wait."""
    state = types.SimpleNamespace(now=1000.0, waits=[])

    def sleep(seconds: float) -> None:
        state.waits.append(seconds)
        state.now += seconds

    fake = types.SimpleNamespace(monotonic=lambda: state.now, sleep=sleep)
    monkeypatch.setattr(context_module, "time", fake)
    return state


def _failing(code: str, times: int, calls: list[str], tag: str = "fn"):
    """A teardown that raises ``code`` the first ``times`` calls, then succeeds."""

    def fn() -> None:
        calls.append(tag)
        if calls.count(tag) <= times:
            raise _error(code)

    return fn


@pytest.mark.parametrize("code", sorted(TRANSIENT_TEARDOWN_CODES))
def test_a_transient_teardown_error_is_retried_until_the_teardown_succeeds(clock, code, caplog):
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    calls: list[str] = []
    ctx.on_cleanup(_failing(code, 3, calls))
    with caplog.at_level(logging.DEBUG, logger=context_module.__name__):
        ctx.run_cleanups()
    assert calls == ["fn"] * 4
    assert clock.waits == [2.0, 4.0, 8.0]
    retries = [r for r in caplog.records if r.levelno == logging.DEBUG and code in r.getMessage()]
    assert len(retries) == 3


def test_the_last_teardown_error_is_raised_when_the_retry_window_runs_out(clock):
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    raised: list[ClientError] = []

    def never_released() -> None:
        raised.append(_error("DependencyViolation"))
        raise raised[-1]

    ctx.on_cleanup(never_released)
    with pytest.raises(RuntimeError, match="1 teardown.*DependencyViolation") as info:
        ctx.run_cleanups()
    assert info.value.__cause__ is raised[-1]
    assert sum(clock.waits) <= TEARDOWN_RETRY_WINDOW_S
    assert max(clock.waits) == context_module.TEARDOWN_RETRY_MAX_DELAY_S
    assert len(raised) == len(clock.waits) + 1


def test_the_cleanup_budget_caps_the_retry_window(clock):
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    ctx.start_deadline(10.0, this_thread=True)
    calls: list[str] = []
    ctx.on_cleanup(_failing("VolumeInUse", 100, calls))
    with pytest.raises(RuntimeError, match="VolumeInUse"):
        ctx.run_cleanups()
    assert clock.waits == [2.0]  # the next 4 s wait would pass half the 10 s budget
    assert len(calls) == 2


def test_a_teardown_that_never_clears_leaves_retry_time_for_the_next(clock):
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    ctx.start_deadline(300.0, this_thread=True)
    calls: list[str] = []
    ctx.on_cleanup(_failing("DependencyViolation", 1, calls, "vpc"))
    ctx.on_cleanup(_failing("DependencyViolation", 1000, calls, "subnet"))
    with pytest.raises(RuntimeError, match="1 teardown"):
        ctx.run_cleanups()
    assert sum(clock.waits[:-1]) <= 150.0
    assert calls[-2:] == ["vpc", "vpc"]  # the later teardown still got its retry


@pytest.mark.parametrize(
    "exc",
    [_error("AccessDenied"), _error("InvalidParameterValue"), ValueError("not a service error")],
)
def test_a_non_transient_teardown_error_is_raised_at_once(clock, exc):
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    calls: list[str] = []

    def fails() -> None:
        calls.append("fn")
        raise exc

    ctx.on_cleanup(fails)
    with pytest.raises(RuntimeError, match="1 teardown") as info:
        ctx.run_cleanups()
    assert info.value.__cause__ is exc
    assert calls == ["fn"] and clock.waits == []


@pytest.mark.parametrize(
    "code", ["InvalidVpcID.NotFound", "ResourceNotFoundException", "NoSuchEntity", "NotFound"]
)
def test_a_not_found_teardown_error_is_not_retried_and_still_raised(clock, code):
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    calls: list[str] = []
    ctx.on_cleanup(_failing(code, 1, calls))
    with pytest.raises(RuntimeError, match=code) as info:
        ctx.run_cleanups()
    assert isinstance(info.value.__cause__, ClientError)
    assert calls == ["fn"] and clock.waits == []


def test_teardown_retries_keep_lifo_order(clock):
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    calls: list[str] = []
    ctx.on_cleanup(lambda: calls.append("vpc"))
    ctx.on_cleanup(_failing("DependencyViolation", 2, calls, "subnet"))
    ctx.on_cleanup(lambda: calls.append("instance"))
    ctx.run_cleanups()
    assert calls == ["instance", "subnet", "subnet", "subnet", "vpc"]


def test_a_holding_teardown_that_runs_out_of_retries_still_holds_the_earlier_ones(clock):
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    calls: list[str] = []
    ctx.on_cleanup(lambda: calls.append("network"))
    ctx.on_cleanup(_failing("ResourceInUseException", 1000, calls, "gateway"), holds_earlier=True)
    with pytest.raises(RuntimeError, match="not run, held by the failed teardown"):
        ctx.run_cleanups()
    assert "network" not in calls


class _BudgetCtx:
    """Records the teardown budget ``run_check`` starts for ``time_left()``."""

    def __init__(self) -> None:
        self._endpoint = ENDPOINT
        self.teardown_budget: float | None = None

    def start_deadline(self, budget_s: float, *, this_thread: bool = False) -> None:
        if this_thread:
            self.teardown_budget = budget_s

    def on_cleanup(self, fn, *, holds_earlier: bool = False) -> None:
        self._cleanups = [*getattr(self, "_cleanups", []), fn]

    def run_cleanups(self) -> None:
        for fn in reversed(getattr(self, "_cleanups", [])):
            fn()


@pytest.mark.parametrize("explicit,want", [(None, 300.0), (5.0, 5.0)])
def test_the_cleanup_timeout_is_300_s_unless_the_caller_gives_one(explicit, want):
    made: list[_BudgetCtx] = []

    def factory() -> _BudgetCtx:
        made.append(_BudgetCtx())
        return made[-1]

    kw = {} if explicit is None else {"cleanup_timeout_s": explicit}
    result = run_module.run_check(factory, "c", "g", lambda ctx: None, **kw)
    assert result.passed is True, result.detail
    assert made[0].teardown_budget == want
    assert DEFAULT_CLEANUP_TIMEOUT_S == TEARDOWN_RETRY_WINDOW_S == 300.0


def test_a_test_cannot_read_which_target_it_runs_against():
    """``Context`` has no ``is_real_aws``: a test reading it is an error, not a mismatch."""
    assert not hasattr(Context, "is_real_aws")

    def run(ctx):
        if ctx.is_real_aws:
            pass

    result = run_module.run_check(lambda: Context(ENDPOINT, creds=FIXED_CREDS), "c", "g", run)
    assert result.verdict == "error" and "is_real_aws" in result.detail, result.detail
