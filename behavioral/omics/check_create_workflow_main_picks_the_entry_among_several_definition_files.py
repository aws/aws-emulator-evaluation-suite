"""create-workflow-main-picks-the-entry-among-several-definition-files."""
from __future__ import annotations

import io
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-workflow-main-picks-the-entry-among-several-definition-files"
GROUP = "workflows"
SERVICES = ["omics"]

# Two independent top-level definitions with disjoint inputs; neither is named main.wdl.
_FILES = {
    "assemble.wdl": """version 1.0

workflow assemble {
  input {
    String sample_label
  }
  output {
    String label_out = sample_label
  }
}
""",
    "summarize.wdl": """version 1.0

workflow summarize {
  input {
    Int window_size
    Boolean keep_gaps
  }
  output {
    Int window_out = window_size
  }
}
""",
}


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, body in _FILES.items():
            zf.writestr(name, body)
    return buf.getvalue()


def _until(read, exits, budget_s: float = 300.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value in exits:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"still {value!r} after {budget_s:.0f}s, waiting for {exits!r}")
        time.sleep(2)


def _create(ctx, omics, main: str) -> str:
    wf_id = omics.create_workflow(name=ctx.unique_name("sim2real-mainsel-"), engine="WDL",
                                  definitionZip=_archive(), main=main,
                                  requestId=ctx.unique_name("sim2real-ms-"), tags={"sim2real": "mainsel"})["id"]

    def drop() -> None:
        try:
            omics.delete_workflow(id=wf_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)
    assert re.fullmatch(r"[0-9]{1,18}", wf_id), f"workflow id {wf_id!r}"
    return wf_id


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With several top-level definition files in one archive, CreateWorkflow's main names the entry:
    each workflow reads back that main and a parameter template of only that file's inputs.
    """
    omics = ctx.client("omics")
    first = _create(ctx, omics, "assemble.wdl")
    second = _create(ctx, omics, "summarize.wdl")

    expected = {
        first: ("assemble.wdl", {"sample_label"}),
        second: ("summarize.wdl", {"window_size", "keep_gaps"}),
    }
    for wf_id, (main, inputs) in expected.items():
        status = _until(lambda w=wf_id: omics.get_workflow(id=w)["status"], ("ACTIVE", "FAILED"))
        got = omics.get_workflow(id=wf_id)
        assert status == "ACTIVE", (
            f"the workflow with main={main!r} ended {status!r}: {got.get('statusMessage')!r}")
        assert got.get("main") == main, f"the workflow reads main={got.get('main')!r}, expected {main!r}"
        template = got.get("parameterTemplate")
        assert isinstance(template, dict) and set(template) == inputs, (
            f"main={main!r} produced parameterTemplate {template!r}, expected the inputs {sorted(inputs)!r}")
        required = sorted(k for k, v in template.items() if not v.get("optional", False))
        assert required == sorted(inputs), (
            f"main={main!r} marked {required!r} required, expected every input {sorted(inputs)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
