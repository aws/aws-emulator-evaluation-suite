"""notebook-lifecycle-config-delete-unlists-and-frees-name."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'notebook-lifecycle-config-delete-unlists-and-frees-name'
GROUP = 'notebook-lifecycle-config'
SERVICES = ['sagemaker']

_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:notebook-instance-lifecycle-config/.+$")


def _script(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listed(sm, fragment: str) -> set[str]:
    names: set[str] = set()
    for page in sm.get_paginator("list_notebook_instance_lifecycle_configs").paginate(
        NameContains=fragment
    ):
        names |= {c["NotebookInstanceLifecycleConfigName"]
                  for c in page["NotebookInstanceLifecycleConfigs"]}
    return names


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _delete_if_present(sm, name: str) -> None:
    """Delete the config unless a describe shows it is already gone."""
    try:
        sm.describe_notebook_instance_lifecycle_config(NotebookInstanceLifecycleConfigName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationException":
            return
        raise
    sm.delete_notebook_instance_lifecycle_config(NotebookInstanceLifecycleConfigName=name)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a notebook instance lifecycle config makes describe refuse it, drops it from the
    list and refuses an update to it, while the freed name can be created again with new scripts.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/notebook-lifecycle-config.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-nblc-")
    on_create = [{"Content": _script("#!/bin/bash\necho first-create\n")}]

    created = sm.create_notebook_instance_lifecycle_config(
        NotebookInstanceLifecycleConfigName=name, OnCreate=on_create,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_if_present(sm, name))
    arn = created["NotebookInstanceLifecycleConfigArn"]
    assert _ARN.match(arn) and arn.endswith(f"/{name}"), f"create returned ARN {arn!r}"

    desc = sm.describe_notebook_instance_lifecycle_config(NotebookInstanceLifecycleConfigName=name)
    got = (desc["NotebookInstanceLifecycleConfigArn"], desc["NotebookInstanceLifecycleConfigName"],
           desc.get("OnCreate"), desc.get("OnStart", []))
    assert got == (arn, name, on_create, []), f"describe before delete read {got!r}"
    listed = _poll(lambda: _listed(sm, name), lambda n: name in n, 60.0, "listing")
    assert name in listed, f"list before delete returned {sorted(listed)!r}"

    deleted = sm.delete_notebook_instance_lifecycle_config(NotebookInstanceLifecycleConfigName=name)
    assert set(deleted) == {"ResponseMetadata"}, f"delete returned members {sorted(deleted)!r}"

    code, message = _error(lambda: sm.describe_notebook_instance_lifecycle_config(
        NotebookInstanceLifecycleConfigName=name))
    assert code == "ValidationException" and message.startswith("Unable to describe ") and message.endswith(" does not exist.)"), (
        f"describe after delete answered {code!r} with a message not naming the config as nonexistent"
    )
    code, message = _error(lambda: sm.update_notebook_instance_lifecycle_config(
        NotebookInstanceLifecycleConfigName=name, OnStart=on_create))
    assert code == "ValidationException" and message.startswith("Unable to update ") and message.endswith(" does not exist)"), (
        f"update after delete answered {code!r} with a message not naming the config as nonexistent"
    )
    remaining = _poll(lambda: _listed(sm, name), lambda n: name not in n, 60.0, "unlisting")
    assert name not in remaining, f"deleted config still lists: {sorted(remaining)!r}"

    on_start = [{"Content": _script("#!/bin/bash\necho second-life\n")}]
    again = sm.create_notebook_instance_lifecycle_config(
        NotebookInstanceLifecycleConfigName=name, OnStart=on_start,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    assert again["NotebookInstanceLifecycleConfigArn"] == arn, (
        f"recreated config has ARN {again['NotebookInstanceLifecycleConfigArn']!r}, first was {arn!r}"
    )
    reborn = sm.describe_notebook_instance_lifecycle_config(NotebookInstanceLifecycleConfigName=name)
    scripts = (reborn.get("OnCreate", []), reborn.get("OnStart"))
    assert scripts == ([], on_start), f"recreated config carries scripts {scripts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
