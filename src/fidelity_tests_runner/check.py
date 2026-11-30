"""``check_main``: run one fidelity test file standalone.

A behavioral fidelity test ends with ``from fidelity_tests_runner import main; main(run)``, so
``python check_x.py --endpoint <url>`` runs it as ``fidelity-tests-runner run <file>`` does and
exits with its verdict. The module's top-level code ran on import, before isolation begins.
"""

import argparse
from collections.abc import Callable
from typing import Any

from fidelity_tests_runner.behavioral.harness import exit_process
from fidelity_tests_runner.behavioral.run import loaded_from
from fidelity_tests_runner.cli import HelpFormatter, add_target_arguments, run_test


def check_main(run: Callable[[Any], None], *, argv: list[str] | None = None) -> None:
    """A fidelity test file run directly: as ``fidelity-tests-runner run <file>``. Never returns.

    The module's top-level code ran on import, before isolation begins.
    """
    path, check = loaded_from(run)
    ap = argparse.ArgumentParser(
        description=f"Run fidelity test {check.name!r} on an emulator",
        formatter_class=HelpFormatter,
    )
    add_target_arguments(ap)
    exit_process(run_test(ap.parse_args(argv), ap, path, check))
