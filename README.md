# AWS Emulator Evaluation Suite

Fidelity tests for
[AWS Emulator](https://docs.aws.amazon.com/emulator/latest/userguide/what-is-service.html), recorded
against AWS, and a command-line tool that runs them against an emulator endpoint.

There are two kinds of fidelity test:

- A **behavioral** fidelity test, `check_<name>.py`, drives a workflow through the AWS SDK (boto3).
  It asserts how AWS behaved: the resulting state of the resources and, where applicable, the error
  code and message.
- A **wire** fidelity test, `<name>.json`, is a recorded exchange with AWS: the requests a scenario
  sent, in setup, task and teardown steps, and AWS's answer to each. The runner replays each step
  and grades the emulator's answer against AWS's: the status, the error code and message, and the
  fields the test expects. Values that differ by nature (generated names, IDs, timestamps) are bound
  from earlier answers or matched by shape.

Every fidelity test was verified against at least two sandboxed AWS accounts.
Behavior that no fidelity test covers is not verified.

This repository is read-only. AI agents author, manage, and maintain it, and populate it with
fidelity tests. It does not accept issues or pull requests. To report a security issue, use the
repository's Security tab.

## Quickstart

Requires [uv](https://docs.astral.sh/uv/) and an AWS Emulator serving AWS on a local HTTPS
endpoint. The emulator writes its access keys and CA certificate under its `HOME`, and
`--emulator-home` points the runner at them.

```bash
uv sync --locked --extra checks

home=$(mktemp -d); HOME=$home aws-emulator -p 4566 & pid=$!
until curl -sk -o /dev/null https://127.0.0.1:4566; do sleep 1; done

uv run fidelity-tests-runner run behavioral/dynamodb/check_update_item_set_list_preserves_element_order.py \
    --endpoint https://127.0.0.1:4566 --emulator-home "$home" \
    --execute-api-url '{endpoint}/_aws/execute-api/{api_id}/{stage}' --report report.json
uv run fidelity-tests-runner run wire/dynamodb/attribute-names-are-case-sensitive.json \
    --endpoint https://127.0.0.1:4566 --emulator-home "$home"

kill $pid; wait $pid
```

`--execute-api-url` is the emulator's API Gateway invoke-URL template; the behavioral fidelity
tests that call a deployed API need it. `uv run fidelity-tests-runner run --help` lists every option. Some behavioral fidelity tests also
call command-line tools: `uv run fidelity-tests-runner requirements <files>` lists what they need.
The tests that build Lambda functions also need `python3.13` on `PATH`. A wire fidelity test needs
nothing beyond the runner.

## Run the suite

Run each fidelity test against a fresh emulator, since some change state an account has only once.
Write each report to one directory, then summarize them:

```bash
mkdir -p reports
for test in behavioral/*/check_*.py wire/*/*.json; do
  home=$(mktemp -d); HOME=$home aws-emulator -p 4566 & pid=$!
  until curl -sk -o /dev/null https://127.0.0.1:4566; do sleep 1; done
  uv run fidelity-tests-runner run "$test" --endpoint https://127.0.0.1:4566 \
      --emulator-home "$home" --execute-api-url '{endpoint}/_aws/execute-api/{api_id}/{stage}' \
      --report "reports/$(echo "$test" | tr / _).json"
  kill $pid; wait $pid
done
uv run fidelity-tests-runner summarize reports --by-service
```

## Results

| Verdict | Exit code | Meaning |
|---|---|---|
| `passed` | 0 | every assertion held; for a wire fidelity test, every step passed |
| `failed` | 11 | an assertion failed or a step diverged, or the test spent its budget |
| `error` | 12 | anything else, e.g. an error the emulator should not return, or a missing tool |
| | 2 | an invalid input, reported before anything runs |
| | 13 | a teardown failed, under `--strict-cleanup` |

A behavioral fidelity test's budget is 60 s, or 600 s for a long-running one; a wire fidelity test
has 600 s for all its steps. `--timeout` sets another budget. A behavioral fidelity test's teardown
has up to 300 s, retrying a delete the emulator answers "in use"; `--cleanup-timeout` sets another.
`run` prints one line per test:

```
[expressions] update-item-set-list-preserves-element-order ... PASS (3093ms)
[wire/dynamodb] dynamodb-attribute-names-are-case-sensitive ... PASS (15/15 steps, 7786ms)
```

`summarize` scores behavioral fidelity tests, wire fidelity tests and wire steps apart. `of` counts
the reports. A test that was not measured (for example, the emulator was not up or a tool was
missing) is excluded, and `scored` counts the rest; the pass rate is `passed` over `scored`:

```
service   fidelity tests  scored  of  passed  pass rate  failed  excluded  cleanup failed
all       behavioral           1   1       1     1.0000  -       -         0
all       wire                 1   1       1     1.0000  -       -         -
all       wire steps          15  15      15     1.0000  -       -         -
dynamodb  behavioral           1   1       1     1.0000  -       -         0
...
```

## Interpreting pass rates

A pass rate reflects both how faithfully the emulator reproduces AWS and how broadly and deeply the
suite covers that service, so on its own it does not measure an emulator's fidelity. The suite grows
with every release, and a service's pass rate can fall between releases because new fidelity tests
were added, without the emulator becoming less faithful. Compare pass rates only on the same suite
version, and read each service's rate together with how many fidelity tests of each kind it has.

## Layout and manifest

```
behavioral/<service>/check_<name>.py   one behavioral fidelity test; <service> is a__b for a cross-service test
behavioral/<service>/deployments/      apps and templates some tests deploy
wire/<service>/<name>.json             one wire fidelity test
manifest.jsonl                         one row per fidelity test
docs/TAXONOMY.md                       what each label means
src/, tests/                           the runner (`fidelity_tests_runner`) and its offline tests
```

Each row of `manifest.jsonl` has a `kind` and an `id`, the fidelity test's ID in reports and
published scores, unique across the manifest; the other fields depend on the `kind`:

| `kind` | Fields |
|---|---|
| `behavioral` | `check_id` (`<service>.<name>`, equal to `id`), `key` (`<service>/<name>`), `path`, `service`, `operations` (the AWS operations it calls), `labels`, `deployments` (the files it deploys) |
| `wire` | `fixture_id` (equal to `id`), `path`, `service`, `operations`, `labels` |

## Isolation

- The runner accepts only a loopback endpoint and signs only with the keys the emulator wrote.
- Each fidelity test runs without the AWS credentials, profiles, or proxy settings in your
  environment.
- A URL the runner builds for a test that points outside the machine or a private network is
  refused.
- An AWS SDK request to a host the emulator does not serve, and a host name a test resolves itself
  through `urllib`, `http.client` or `requests`, fail the test ("the emulator serves no address")
  before anything is sent.
- The runner does not restrict the network access of the tools and containers a test starts.

## License

[CC0 1.0](LICENSE)
