"""A module requirement names the full dotted module."""

import pytest

from fidelity_tests_runner.behavioral.harness import RequiredModuleMissing, require_modules


def test_require_modules_checks_the_full_dotted_name():
    require_modules("fidelity_tests_runner.verdicts")
    with pytest.raises(RequiredModuleMissing):
        require_modules("fidelity_tests_runner.no_such_submodule")
    with pytest.raises(RequiredModuleMissing):
        require_modules("fidelity_tests_runner_no_such_module.child")
