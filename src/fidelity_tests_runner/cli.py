"""The command line: ``fidelity-tests-runner run``, ``summarize`` and ``requirements``.

``run`` picks the engine by file: a ``*.json`` under a ``wire/`` directory is a wire fidelity
test, replayed and graded step by step; any other file is a behavioral fidelity test. A behavioral
fidelity test file ends with ``if __name__ == "__main__": from fidelity_tests_runner import main;
main(run)``, so ``python check_x.py --endpoint <url>`` runs it through the same path as
``fidelity-tests-runner run check_x.py``, with the same options, output and exit code:
``EXIT_PASS`` / ``EXIT_FAILED`` / ``EXIT_ERROR``, ``EXIT_CLEANUP`` for a failed teardown under
``--strict-cleanup``, and 2 for an input error.
"""

import argparse
import json
import logging
import os
import re
import stat
import sys
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import Any, TextIO

import botocore
from botocore.credentials import Credentials

from fidelity_tests_runner import __version__, isolate, minted_credentials, verdicts
from fidelity_tests_runner.behavioral.context import FIXED_CREDS, Context
from fidelity_tests_runner.behavioral.harness import (
    DEFAULT_CLEANUP_TIMEOUT_S,
    DEFAULT_REGION,
    EXIT_CLEANUP,
    EXIT_ERROR,
    EXIT_FAILED,
    EXIT_PASS,
    VERDICT_ERROR,
    VERDICT_FAILED,
    VERDICT_PASSED,
    CheckResult,
    exit_process,
)
from fidelity_tests_runner.behavioral.requirements import requirements_of
from fidelity_tests_runner.behavioral.run import (
    REPORT_SCHEMA,
    LoadedCheck,
    run_file,
    status_label,
)
from fidelity_tests_runner.budget import (
    EMULATOR_BUDGET_S,
    EMULATOR_MAX_BUDGET_S,
    REAL_TIME_TAG,
    RETRY_BUDGET_S,
    SLOW_TOOLS,
    positive_seconds,
)
from fidelity_tests_runner.manifest import KIND_BEHAVIORAL, KIND_WIRE
from fidelity_tests_runner.target import is_loopback_endpoint, require_loopback
from fidelity_tests_runner.wire.replay import FIXTURE_BUDGET_S
from fidelity_tests_runner.wire.run import (
    FixtureRefused,
    FixtureResult,
    is_wire_fixture,
    load_fixture,
    run_fixture,
)

_EXIT_FOR_VERDICT = {
    VERDICT_PASSED: EXIT_PASS,
    VERDICT_FAILED: EXIT_FAILED,
    VERDICT_ERROR: EXIT_ERROR,
}


class InputError(ValueError):
    """The run's own input is wrong; nothing was sent to the emulator."""


class HelpFormatter(argparse.ArgumentDefaultsHelpFormatter):
    """Shows an option's default, unless it has none or its help already names it."""

    def _get_help_string(self, action: argparse.Action) -> str | None:
        if action.default in (None, False) or "default" in (action.help or ""):
            return action.help
        return super()._get_help_string(action)


def add_target_arguments(ap: argparse.ArgumentParser) -> None:
    """The options of a run: the emulator, how to authenticate to it, budgets, the report."""
    emulator = ap.add_argument_group("Emulator")
    emulator.add_argument("--endpoint", required=True, help="the emulator's base URL")
    emulator.add_argument(
        "--region", default=DEFAULT_REGION, help="the AWS region the clients address"
    )
    emulator.add_argument(
        "--emulator-home",
        type=Path,
        help="the HOME the emulator was started with, searched for its key file and CA "
        "(default: this process's HOME)",
    )
    emulator.add_argument(
        "--own-host",
        action="append",
        metavar="HOST|*.SUFFIX",
        help="a documented own host of the emulator beyond loopback and the endpoint host "
        "(repeatable; default: FIDELITY_TESTS_OWN_HOSTS)",
    )
    emulator.add_argument(
        "--execute-api-url",
        help="the emulator's API Gateway invoke-URL template, for ctx.api_url "
        "(default: FIDELITY_TESTS_EXECUTE_API_URL_TEMPLATE; with none, a test that needs an "
        "invoke URL fails; behavioral fidelity tests only)",
    )
    emulator.add_argument(
        "--s3-website-url",
        metavar="TEMPLATE",
        help="the emulator's S3 website endpoint template, an http(s) URL naming {bucket} and only "
        "{region}, {host} and {port} (the endpoint's), for ctx.s3_website_urls (default: "
        "FIDELITY_TESTS_S3_WEBSITE_URL; behavioral fidelity tests only)",
    )
    auth = ap.add_argument_group("Auth & TLS")
    auth.add_argument(
        "--auth",
        choices=("on", "off"),
        default="on",
        help="on: sign with the keys the emulator minted, and refuse to run without them; off: "
        "sign with the fixed keys test/test",
    )
    auth.add_argument(
        "--credentials-file",
        type=Path,
        help="the emulator's key file (aws_access_key_id=... / aws_secret_access_key=...); "
        "default: <emulator home>/<dir>/<port>/emulator_credentials",
    )
    auth.add_argument(
        "--ca-bundle",
        help="CA bundle to verify an https emulator against (default: the ca.pem it publishes "
        "beside its keys, for a loopback endpoint)",
    )
    auth.add_argument(
        "--no-verify-ssl", action="store_true", help="do not verify TLS; loopback endpoints only"
    )
    budgets = ap.add_argument_group("Budgets & cleanup")
    budgets.add_argument(
        "--timeout",
        type=positive_seconds,
        help=f"budget (s); by default {EMULATOR_MAX_BUDGET_S:.0f} for a {REAL_TIME_TAG} "
        f"behavioral fidelity test or one that requires {', '.join(sorted(SLOW_TOOLS))}, "
        f"else {EMULATOR_BUDGET_S:.0f}; {FIXTURE_BUDGET_S:.0f} for all of a wire fidelity test's "
        "steps",
    )
    budgets.add_argument(
        "--retry-timeout",
        action="store_true",
        help=f"run a timed-out test once more under max({RETRY_BUDGET_S:.0f}s, its budget); "
        "the retry's verdict stands (behavioral fidelity tests only)",
    )
    budgets.add_argument(
        "--strict-cleanup",
        action="store_true",
        help=f"exit {EXIT_CLEANUP} when a teardown raised or did not finish (the verdict stands; "
        "behavioral fidelity tests only)",
    )
    budgets.add_argument(
        "--cleanup-timeout",
        type=positive_seconds,
        help=f"a fidelity test's teardown budget (s; default {DEFAULT_CLEANUP_TIMEOUT_S:g}; "
        "behavioral fidelity tests only)",
    )
    output = ap.add_argument_group("Output")
    output.add_argument(
        "--report",
        help="write the JSON report to this file, or - for stdout (the console line then goes to "
        "stderr)",
    )


def resolve_creds(
    endpoint: str, auth: str, credentials_file: Path | None, emulator_home: Path | None
) -> dict[str, str]:
    """The key pair every client signs with, or ``InputError`` when ``--auth on`` finds none."""
    if emulator_home is not None:
        if not emulator_home.is_dir():
            raise InputError(f"--emulator-home {emulator_home} is not a directory")
        minted_credentials.key_home = emulator_home
    if auth == "off":
        if credentials_file is not None:
            raise InputError("--credentials-file needs --auth on")
        return dict(FIXED_CREDS)
    try:
        if credentials_file is not None:
            minted = minted_credentials.read_key_file(credentials_file)
        else:
            minted = minted_credentials.minted_credentials(endpoint)
    except ValueError as exc:
        raise InputError(str(exc)) from exc
    if minted is None and not is_loopback_endpoint(endpoint):
        raise InputError(
            f"--auth on: key files are looked up for a loopback endpoint only, not {endpoint}; "
            "pass --credentials-file, or --auth off for an emulator started without auth"
        )
    if minted is None:
        home = minted_credentials.key_home or Path.home()
        raise InputError(
            f"--auth on: no key file for {endpoint} under {home} (an --auth on emulator writes "
            f"<dir>/<port>/{minted_credentials.KEY_FILE} there); pass --credentials-file or "
            "--emulator-home, or --auth off for an emulator started without auth"
        )
    return {"aws_access_key_id": minted.access_key, "aws_secret_access_key": minted.secret_key}


@cache
def _region_patterns() -> tuple[re.Pattern, ...]:
    """Every partition's region name pattern, from botocore's ``partitions.json``."""
    data = json.loads((Path(botocore.__file__).parent / "data" / "partitions.json").read_text())
    return tuple(re.compile(p["regionRegex"]) for p in data["partitions"])


def require_region(region: str) -> None:
    """Raise ``InputError`` unless ``region`` is shaped like a region of some AWS partition."""
    if not any(p.fullmatch(region) for p in _region_patterns()):
        raise InputError(f"--region {region!r} is not an AWS region name")


def target_inputs(args: argparse.Namespace) -> tuple[bool | str, dict[str, str]]:
    """The ``verify`` and key pair of the parsed target options; ``InputError`` when wrong.

    An AWS endpoint is refused before any key is read.
    """
    try:
        isolate.refuse_optimized()
    except isolate.OptimizedPython as exc:
        raise InputError(str(exc)) from exc
    try:
        require_loopback(args.endpoint)
    except ValueError as exc:
        raise InputError(str(exc)) from exc
    require_region(args.region)
    if args.ca_bundle and args.no_verify_ssl:
        raise InputError("--ca-bundle and --no-verify-ssl contradict each other")
    if args.ca_bundle and not Path(args.ca_bundle).is_file():
        raise InputError(f"--ca-bundle {args.ca_bundle} is not a file")
    verify: bool | str = args.ca_bundle or not args.no_verify_ssl
    creds = resolve_creds(args.endpoint, args.auth, args.credentials_file, args.emulator_home)
    return verify, creds


def context_factory(args: argparse.Namespace) -> tuple[Callable[[], Context], bool | str]:
    """A factory of Contexts for the parsed target options, and the ``verify`` it uses.

    Every input is checked here, before anything runs, so an input error is never a verdict.
    """
    verify, creds = target_inputs(args)

    def factory() -> Context:
        return Context(
            args.endpoint,
            args.region,
            verify_ssl=verify,
            creds=creds,
            execute_api_url=args.execute_api_url,
            s3_website_url=getattr(args, "s3_website_url", None),
            own_hosts=getattr(args, "own_host", None),
        )

    try:
        factory()
    except ValueError as exc:
        raise InputError(str(exc)) from exc
    return factory, verify


def run_config(args: argparse.Namespace) -> dict[str, Any]:
    """The run options a report records: every one that weakens a default, and the budget's."""
    return {
        "auth": args.auth,
        "credentials_file": args.credentials_file is not None,
        "ca_bundle": bool(args.ca_bundle),
        "no_verify_ssl": bool(args.no_verify_ssl),
        "timeout_s": args.timeout,
        "retry_timeout": bool(args.retry_timeout),
    }


#: Characters a terminal may act on: C0 and C1 controls but newline and tab, and DEL.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _printable(text: str) -> str:
    """``text`` with every terminal control character shown as its escape, never sent raw.

    A detail carries what the emulator answered, which must not move the cursor, recolour, retitle
    or rewrite a line of the console.
    """
    return _CONTROL.sub(lambda m: m.group(0).encode("unicode_escape").decode("ascii"), text)


def _result_lines(result: CheckResult) -> list[str]:
    status = status_label(result)
    kind = verdicts.classify(result)
    if kind not in (verdicts.KIND_PASSED, verdicts.KIND_FAILED, verdicts.KIND_NOT_UP):
        status = f"{status} [{kind}]"
    if result.retried_after_timeout:
        status = f"{status} (retry after a timeout)"
    lines = [f"[{result.group}] {result.name} ... {status} ({result.duration_ms:.0f}ms)"]
    if result.detail and not result.passed:
        lines.append(result.detail)
    if result.cleanup_detail:
        lines.append(f"cleanup: {result.cleanup_detail}")
    return lines


def open_report(path: Path) -> TextIO:
    """``path`` opened for the report: readable by this user only, never through a link.

    An existing file must be a regular file this user owns; it is emptied. Anything else raises
    ``InputError``, before the check runs.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise InputError(f"--report {path}: {exc.strerror or exc}") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
        os.close(fd)
        raise InputError(f"--report {path} is not a regular file this user owns")
    os.fchmod(fd, 0o600)
    os.ftruncate(fd, 0)
    return open(fd, "w", encoding="utf-8")


def _report_file(args: argparse.Namespace) -> TextIO | None:
    """The ``--report`` file, opened before the test runs; None for none or ``-`` (stdout)."""
    return open_report(Path(args.report)) if args.report and args.report != "-" else None


def _emit(args: argparse.Namespace, out: TextIO | None, lines: list[str], report: dict) -> None:
    """Print a test's console lines, then write its report where ``--report`` names."""
    console = sys.stderr if args.report == "-" else sys.stdout
    for line in lines:
        print(_printable(line), file=console)
    if not args.report:
        return
    text = json.dumps(report, indent=2, sort_keys=True, default=str)
    if out is None:
        print(text)
    else:
        with out:
            out.write(text + "\n")


def _exit_code(result: CheckResult, strict_cleanup: bool) -> int:
    if strict_cleanup and result.cleanup_failed:
        return EXIT_CLEANUP
    return _EXIT_FOR_VERDICT[result.verdict]


def run_test(
    args: argparse.Namespace,
    ap: argparse.ArgumentParser,
    path: Path,
    check: LoadedCheck | None = None,
) -> int:
    """Run one fidelity test for parsed ``args``: print its result, write its report, exit code.

    ``check`` is the file already loaded (a test file run directly). Exits the process at once,
    without waiting for its threads, when the test timed out or was retried after a timeout.
    """
    try:
        factory, verify = context_factory(args)
        out = _report_file(args)
    except InputError as exc:
        ap.error(str(exc))
    result, report = run_file(
        path,
        factory,
        endpoint=args.endpoint,
        verify_ssl=verify,
        timeout_s=args.timeout,
        cleanup_timeout_s=args.cleanup_timeout or DEFAULT_CLEANUP_TIMEOUT_S,
        retry_timeouts=args.retry_timeout,
        run_config=run_config(args),
        check=check,
    )
    _emit(args, out, _result_lines(result), report)
    code = _exit_code(result, args.strict_cleanup)
    if result.timed_out or result.retried_after_timeout:
        exit_process(code, abandon=True)  # its threads would hold a normal exit past the budget
    return code


#: Options a wire fidelity test has no use for: it runs no test code, tool or teardown of its own.
_BEHAVIORAL_ONLY = {
    "retry_timeout": "--retry-timeout",
    "strict_cleanup": "--strict-cleanup",
    "execute_api_url": "--execute-api-url",
    "s3_website_url": "--s3-website-url",
    "cleanup_timeout": "--cleanup-timeout",
}


def _fixture_lines(result: FixtureResult) -> list[str]:
    status = {VERDICT_PASSED: "PASS", VERDICT_FAILED: "FAILED", VERDICT_ERROR: "ERROR"}
    label = "NOT-UP" if result.kind == verdicts.KIND_NOT_UP else status[result.verdict]
    if result.kind not in (verdicts.KIND_PASSED, verdicts.KIND_FAILED, verdicts.KIND_NOT_UP):
        label = f"{label} [{result.kind}]"
    score = result.outcome.score
    steps = f"{score.get('passed', 0)}/{score.get('total', 0)} steps"
    lines = [
        f"[wire/{result.service}] {result.fixture_id} ... {label} ({steps}, "
        f"{result.duration_ms:.0f}ms)"
    ]
    if result.detail and not result.passed:
        lines.append(result.detail)
    return lines


def run_wire(args: argparse.Namespace, ap: argparse.ArgumentParser, path: Path) -> int:
    """Replay one wire fidelity test for ``args``: print its result, write its report, exit code.

    The wire fidelity test is validated against its schema first; a refused one is an input error.
    """
    try:
        for dest, flag in _BEHAVIORAL_ONLY.items():
            if getattr(args, dest, None):
                raise InputError(
                    f"{flag} applies to behavioral fidelity tests, not to a wire fidelity test"
                )
        verify, creds = target_inputs(args)
        doc = load_fixture(path)
        out = _report_file(args)
    except (InputError, FixtureRefused) as exc:
        ap.error(str(exc))
    budget_s = args.timeout or FIXTURE_BUDGET_S
    result = run_fixture(
        path,
        doc,
        endpoint=args.endpoint,
        region=args.region,
        credentials=Credentials(creds["aws_access_key_id"], creds["aws_secret_access_key"]),
        verify_ssl=verify,
        own_hosts=args.own_host,
        budget_s=budget_s,
    )
    report = {
        "schema": REPORT_SCHEMA,
        "kind": KIND_WIRE,
        "endpoint": args.endpoint,
        "file": path.name,
        "fixture": result.entry(),
        "emulator_tls": result.emulator_tls,
        "config": {k: v for k, v in run_config(args).items() if k != "retry_timeout"},
    }
    _emit(args, out, _fixture_lines(result), report)
    return _EXIT_FOR_VERDICT[result.verdict]


def _cmd_run(args: argparse.Namespace, ap: argparse.ArgumentParser) -> int:
    path = Path(args.check)
    if not path.is_file():
        ap.error(f"{path} is not a file")
    if is_wire_fixture(path):
        return run_wire(args, ap, path)
    return run_test(args, ap, path)


def _report_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        files += sorted(path.rglob("*.json")) if path.is_dir() else [path]
    return files


def _wire_steps(rows: list[tuple[str, int, int]]) -> dict[str, Any]:
    """``n``, ``passed`` and ``pass_rate`` over the steps of ``(fixture_id, passed, total)`` rows.

    A wire fidelity test that appears twice counts once: the one read last wins.
    """
    latest = {fixture: (passed, total) for fixture, passed, total in rows}
    n = sum(total for _, total in latest.values())
    passed = sum(p for p, _ in latest.values())
    return {"n": n, "passed": passed, "pass_rate": round(passed / n, 4) if n else 0.0}


def _wire_row(fixture: dict) -> tuple[str, str, str, int, int] | None:
    """``(fixture_id, service, kind, steps passed, steps total)`` of a wire report's ``fixture``."""
    fixture_id, kind, score = fixture.get("fixture_id"), fixture.get("kind"), fixture.get("score")
    if not isinstance(fixture_id, str) or kind not in verdicts.KINDS:
        return None
    score = score if isinstance(score, dict) else {}
    passed, total = score.get("passed", 0), score.get("total", 0)
    if not all(isinstance(x, int) and not isinstance(x, bool) for x in (passed, total)):
        return None
    if kind in verdicts.EXCLUDED_KINDS:
        passed = total = 0  # the target was not measured, so neither are its steps
    return fixture_id, str(fixture.get("service", "")), kind, passed, total


def summarize(paths: list[str]) -> tuple[dict[str, Any], list[str]]:
    """``verdicts.score`` over the reports ``fidelity-tests-runner run`` wrote, and the problems.

    The top level scores the behavioral fidelity tests, with ``by_service`` the score of each
    service's tests. ``wire`` scores the wire fidelity tests apart: ``fixtures`` (``verdicts.tally``
    of their verdicts) and ``steps`` (the steps passed of every scored wire fidelity test's
    steps), each also
    ``by_service``. A file that is not such a report is named in the problems and left out.
    """
    rows: list[tuple[str, str, str, bool]] = []
    wire_rows: list[tuple[str, str, str, int, int]] = []
    problems: list[str] = []
    for path in _report_files(paths):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            problems.append(f"{path}: {exc}")
            continue
        if not isinstance(report, dict) or report.get("schema") != REPORT_SCHEMA:
            problems.append(f"{path}: not a {REPORT_SCHEMA} report")
            continue
        if report.get("kind") == KIND_WIRE:
            fixture = report.get("fixture")
            row = _wire_row(fixture) if isinstance(fixture, dict) else None
            if row is None:
                problems.append(f"{path}: not a {REPORT_SCHEMA} wire report: no fixture_id, kind")
            else:
                wire_rows.append(row)
            continue
        if report.get("kind", KIND_BEHAVIORAL) != KIND_BEHAVIORAL:
            problems.append(f"{path}: not a {REPORT_SCHEMA} report: kind {report.get('kind')!r}")
            continue
        check = report.get("check")
        if not isinstance(check, dict):
            check = {}
        test, kind = check.get("check_id"), check.get("kind")
        if not isinstance(test, str) or kind not in verdicts.KINDS:
            problems.append(f"{path}: not a {REPORT_SCHEMA} report: no check_id or known kind")
            continue
        svc = str(check.get("service", ""))
        rows.append((test, svc, kind, bool(check.get("cleanup_failed"))))
    services: dict[str, list[tuple[str, str, bool]]] = {}
    for test, svc, kind, cleanup_failed in rows:
        services.setdefault(svc, []).append((test, kind, cleanup_failed))
    summary = verdicts.tally((t, k, c) for t, _, k, c in rows)
    summary["by_service"] = {svc: verdicts.tally(rs) for svc, rs in sorted(services.items())}
    wire_services = sorted({svc for _, svc, _, _, _ in wire_rows})
    summary["wire"] = {
        "fixtures": verdicts.tally((f, k, False) for f, _, k, _, _ in wire_rows),
        "steps": _wire_steps([(f, p, t) for f, _, _, p, t in wire_rows]),
        "by_service": {
            svc: {
                "fixtures": verdicts.tally(
                    (f, k, False) for f, s, k, _, _ in wire_rows if s == svc
                ),
                "steps": _wire_steps([(f, p, t) for f, s, _, p, t in wire_rows if s == svc]),
            }
            for svc in wire_services
        },
    }
    return summary, problems


_COLUMNS = (
    "service",
    "fidelity tests",
    "scored",
    "of",
    "passed",
    "pass rate",
    "failed",
    "excluded",
    "cleanup failed",
)
#: The columns ``summarize`` right-aligns: the counts and the rate.
_NUMERIC = range(2, 6)


def _by_kind(counts: dict[str, int]) -> str:
    return " ".join(f"{k}={v}" for k, v in counts.items() if v) or "-"


def _tally_row(service: str, what: str, score: dict[str, Any], cleanup: bool) -> tuple:
    return (
        service,
        what,
        score["n"],
        score["n_total"],
        score["passed"],
        f"{score['pass_rate']:.4f}",
        _by_kind(score["failed_by_kind"]),
        _by_kind(score["excluded_by_kind"]),
        score["n_cleanup_failed"] if cleanup else "-",
    )


def _steps_row(service: str, steps: dict[str, Any]) -> tuple:
    rate = f"{steps['pass_rate']:.4f}"
    return (service, "wire steps", steps["n"], steps["n"], steps["passed"], rate, "-", "-", "-")


def summary_rows(summary: dict[str, Any], by_service: bool) -> list[tuple]:
    """The rows of ``summarize``'s table: all services, then each service with ``by_service``.

    Each service has a row of behavioral fidelity tests, of wire fidelity tests and of wire steps,
    where it has any.
    """
    wire = summary["wire"]
    groups = [("all", summary, wire)]
    if by_service:
        services = sorted(summary["by_service"].keys() | wire["by_service"].keys())
        groups += [(s, summary["by_service"].get(s), wire["by_service"].get(s)) for s in services]
    rows = []
    for service, behavioral, wire_score in groups:
        if behavioral and behavioral["n_total"]:
            rows.append(_tally_row(service, KIND_BEHAVIORAL, behavioral, cleanup=True))
        if wire_score and wire_score["fixtures"]["n_total"]:
            rows.append(_tally_row(service, KIND_WIRE, wire_score["fixtures"], cleanup=False))
            rows.append(_steps_row(service, wire_score["steps"]))
    return rows


def _print_table(rows: list[tuple]) -> None:
    table = [_COLUMNS, *(tuple(str(cell) for cell in row) for row in rows)]
    widths = [max(len(row[i]) for row in table) for i in range(len(_COLUMNS))]
    for row in table:
        cells = (
            cell.rjust(w) if i in _NUMERIC else cell.ljust(w)
            for i, (cell, w) in enumerate(zip(row, widths, strict=True))
        )
        print("  ".join(cells).rstrip())


def _cmd_summarize(args: argparse.Namespace, ap: argparse.ArgumentParser) -> int:
    summary, problems = summarize(args.reports)
    for problem in problems:
        print(f"skipped {problem}", file=sys.stderr)
    total = summary["n_total"] + summary["wire"]["fixtures"]["n_total"]
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    elif total:
        _print_table(summary_rows(summary, args.by_service))
    else:
        print("no fidelity test reports", file=sys.stderr)
    return 0 if total else 1


def _cmd_requirements(args: argparse.Namespace, ap: argparse.ArgumentParser) -> int:
    reports = []
    for raw in args.checks:
        path = Path(raw)
        if not path.is_file():
            ap.error(f"{path} is not a file")
        reports.append(requirements_of(path))
    if args.json:
        print(json.dumps(reports, indent=2, sort_keys=True))
    else:
        for r in reports:
            print(r["file"])
            for key in ("tools", "python_packages", "missing_tools", "missing_python_packages"):
                print(f"  {key}: {', '.join(r[key]) or '-'}")
            for note in r["notes"]:
                print(f"  note: {note}")
    return 1 if any(r["missing_tools"] or r["missing_python_packages"] for r in reports) else 0


def main(argv: list[str] | None = None) -> int:
    """``fidelity-tests-runner`` console entrypoint."""
    ap = argparse.ArgumentParser(
        prog="fidelity-tests-runner",
        description="Run AWS fidelity tests, behavioral and wire, against an emulator.",
        formatter_class=HelpFormatter,
    )
    ap.add_argument("--version", action="version", version=f"fidelity-tests-runner {__version__}")
    ap.add_argument("-v", "--verbose", action="store_true", help="log at INFO")
    sub = ap.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser(
        "run", help="run one fidelity test against an emulator", formatter_class=HelpFormatter
    )
    run_p.add_argument(
        "check",
        metavar="TEST",
        help="a behavioral fidelity test, check_<name>.py, or a wire fidelity test, "
        "wire/<service>/<name>.json",
    )
    add_target_arguments(run_p)

    req_p = sub.add_parser(
        "requirements",
        help="list the tools and Python packages behavioral fidelity tests need, and which are "
        "absent",
    )
    req_p.add_argument(
        "checks",
        nargs="+",
        metavar="TEST",
        help="behavioral fidelity test files (check_<name>.py); a wire fidelity test needs none",
    )
    req_p.add_argument("--json", action="store_true", help="print the lists as JSON")

    sum_p = sub.add_parser(
        "summarize",
        help="score the reports `run` wrote: n, passed, failure kinds, exclusions; behavioral "
        "fidelity tests, wire fidelity tests and wire steps apart",
    )
    sum_p.add_argument(
        "reports", nargs="+", help="report files, or directories searched for *.json"
    )
    sum_p.add_argument("--by-service", action="store_true", help="one line per service")
    sum_p.add_argument("--json", action="store_true", help="print the summary as JSON")

    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING)
    if args.command == "run":
        return _cmd_run(args, run_p)
    if args.command == "summarize":
        return _cmd_summarize(args, sum_p)
    return _cmd_requirements(args, req_p)
