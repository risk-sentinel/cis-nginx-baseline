# cis-nginx-baseline

[![Quality gate](https://sonarcloud.io/api/project_badges/quality_gate?project=risk-sentinel_cis-nginx-baseline)](https://sonarcloud.io/summary/new_code?id=risk-sentinel_cis-nginx-baseline)

InSpec / CINC Auditor profile validating an **NGINX** installation against the
**CIS NGINX Benchmark v3.0.0** — 44 controls across installation, permissions,
network configuration, logging, TLS and request handling.

---

## Where this runs

**On the nginx host.** The profile reads a real configuration file and inspects
the running system, so it needs `local://` on the host itself or
`ssh://user@host` for a remote one:

```bash
# on the host
cinc-auditor exec . -t local:// --input-file inputs/mine.yml

# remotely
cinc-auditor exec . -t ssh://user@host --input-file inputs/mine.yml
```

Pointing it somewhere without nginx does not fail loudly — it produces a thin
run that looks like a clean one.

---

## Quickstart

```bash
git clone https://github.com/risk-sentinel/cis-nginx-baseline
cd cis-nginx-baseline

cp inputs/example.yml inputs/mine.yml     # then edit — see Inputs below
cinc-auditor vendor . --overwrite

cinc-auditor exec . -t local:// \
  --input-file inputs/mine.yml \
  --reporter cli json:results.json
```

Root or an account able to read `/etc/nginx` and the nginx process table.

### What a first run looks like

Measured against a representative TLS-terminating configuration:

**44 controls, 58 results — roughly 28 passed / 17 failed / 13 skipped, zero
control source-code errors.**

That run used a sample configuration on a host **without the nginx binary
installed**, so the version, module and process controls behaved as
"cannot determine" rather than being exercised. On a real server those execute
and the pass/fail split moves. The number to take from it is 58 results and zero
errors — if your run produces far fewer, the profile is not reading your
configuration.

---

## Inputs

Fully documented in [`inputs/example.yml`](inputs/example.yml).

| Group | Inputs |
|---|---|
| **Required** | `nginx_conf_path`, `nginx_service_user` |
| **Terminate layer** | `nginx_tls_termination` |
| **Policy** | `nginx_authorized_ports`, `nginx_authorized_dynamic_modules`, `nginx_min_version`, `nginx_approved_ecdh_curves`, `nginx_approved_http_methods`, `nginx_http3_required`, `nginx_require_ip_filtering`, `nginx_allowed_cidrs` |
| **Logging** | `logging_strategy`, `logging_requirements`, `logging_attestation_reference` |
| **Attestation** | the `*_base` URIs, `c_1_2_1_attestation_uri` |

**`nginx_tls_termination` is the input to get right first.** TLS is validated
wherever it actually terminates — in nginx (`nginx`), at a load balancer in front
(`alb`), or detected from the configuration (`auto`). A consumer terminating TLS
at an ALB and leaving this unset reads a column of failures for something
another layer is doing correctly.

**`nginx_min_version` empty means no version floor is enforced**, not that any
version passes review. Set it to your supported baseline.

---

## Controls

44 controls following the CIS NGINX v3.0.0 numbering:

| Section | Assesses |
|---|---|
| 1 | installation — package source, dynamic modules, version currency |
| 2 | basic configuration — worker user, permissions, `server_tokens`, listening ports |
| 3 | logging — access and error logs, log format, rotation, remote logging |
| 4 | encryption — TLS protocols and ciphers, ECDH curves, HSTS, certificate handling |
| 5 | request handling — timeouts, buffer limits, allowed methods, IP filtering |

---

## Running without GitHub access

Every release carries a `.tar.gz` asset, built and verified by
`.github/workflows/release-artifact.yml`.

It holds this profile. This one declares no `depends:`, so there is no resource
pack to carry, but the asset is still the supported way to move it across to a
consumer who cannot reach github.com.

Assets are attached to every release cut **after this workflow landed**; earlier
releases have none.

```bash
VERSION=<the release you want>

# once, from somewhere that CAN reach GitHub
curl -LO https://github.com/risk-sentinel/cis-nginx-baseline/releases/download/$VERSION/cis-nginx-v3.0.0-$VERSION.tar.gz

# then, on the isolated side
mkdir -p cis-nginx-v3.0.0 && tar xzf cis-nginx-v3.0.0-$VERSION.tar.gz -C cis-nginx-v3.0.0
cd cis-nginx-v3.0.0
cinc-auditor exec . -t local:// --input-file inputs/example.yml
```

**Extract it, then run from inside the directory.** That is the shape the CI
templates use and the only one that is tested.

The asset is verified before it is attached: the release job rejects an archive
that declares `depends:` but carries no `vendor/`, and it rejects one that will
not **load with the network switched off**. A tarball that exists is not a
tarball that works.

### From CI

Both templates take `profile_source`, defaulting to `git` — existing callers are
unaffected:

| value | behaviour |
| --- | --- |
| `git` | Vendor from the declared remotes. Needs to reach them. |
| `archive` | Unpack a release artifact. Contacts no remote. Requires `archive_path`. |

`archive` **never falls back to `git`.** An empty or missing `archive_path` fails
the job, as does an archive that declares dependencies but carries none. A
fallback would defeat the isolation the mode exists for *and* still report a
successful scan.

GitHub Actions:

```yaml
uses: risk-sentinel/cis-nginx-baseline/.github/workflows/exec-evidence.yml@<version>
with:
  profile_source: archive
  archive_path: ./cis-nginx-v3.0.0-<version>.tar.gz
```

GitLab:

```yaml
include:
  - project: <your-org>/cis-nginx-baseline
    ref: <version>
    file: /ci/jobs/exec-evidence.yml
    inputs:
      profile_source: archive
      archive_path: ./cis-nginx-v3.0.0-<version>.tar.gz
```

## Producing evidence

A `--reporter cli` run tells you the answer. It does not produce something an
assessor can trace back to what was assessed, when, by whom, or from which
scanner output. For that, use the CI templates — the whole pipeline, in YAML
with no helper scripts behind it:

**GitHub**

```yaml
jobs:
  evidence:
    uses: risk-sentinel/cis-nginx-baseline/.github/workflows/exec-evidence.yml@main
    with:
      target: my-web-host
      boundary: my-boundary
      aws_region: us-east-1
      profile_name: cis-nginx-v3.0.0
      profile_version: "0.1.0"
      inputs_file: inputs/mine.yml
      target_uri: 'local://'
```

**GitLab**

```yaml
include:
  - project: risk-sentinel/cis-nginx-baseline
    ref: v0.1.9
    file: /ci/jobs/exec-evidence.yml
    inputs:
      target: my-web-host
      boundary: my-boundary
      aws_region: us-east-1
      profile_name: cis-nginx-v3.0.0
      profile_version: "0.1.0"
      inputs_file: inputs/mine.yml
```

`target`, `boundary`, `aws_region`, `profile_name` and `profile_version` are
required and have no defaults. A missing one is rejected before the job starts —
GitHub refuses the `workflow_call`, GitLab refuses the `include` — rather than
running against the wrong account or filing the results under the wrong label.
`inputs_file` defaults to `inputs/example.yml`, which runs with example values,
so set it to your own copy. See [docs/ci-templates.md](docs/ci-templates.md) for
the full contract, including which secrets are genuinely optional.

An `include:` brings YAML and nothing else, which is why the logic lives in the
YAML rather than in a script an including project would never receive. The
templates are carried in this repository on purpose: clone it or include it and
you have the entire pipeline, with nothing else to install.

### The order, and why it is that order

```
create passthrough -> execute -> convert (gate) -> apply -> label (gate)
                   -> validate (gate) -> display
```

The audit record is built **before** the scan, because that is when the honest
start time and the pipeline provenance are known. Only finish time, the artifact
digest and the outcome counts are added afterwards.

### Two artifacts

| artifact | shape | for |
|---|---|---|
| `results.final.json` | HDF v3 `baselines[]` | authoritative evidence — schema-validated, carries the audit record and typed target components, feeds `hdf convert --to oscal-sar` |
| `results-heimdall.json` | InSpec exec-json `profiles[]` | loading into Heimdall |

The Heimdall artifact is a **copy, not a conversion**. Tested against a live
Heimdall: every `profiles[]` variant loads, including the output of both
`--to hdf@1` and `--to hdf@2`; only the `baselines[]` v3 document is refused. So
the choice is fidelity, and every conversion path drops `resource_params` from
each result plus `depends` / `status` / `status_message` from the profile.
Copying what cinc-auditor already wrote loses nothing.

**Do not reach for `hdf convert --to hdf@2`.** The `hdf@N` namespace was
renumbered between hdf-libs 3.4.1 and 3.5.1 — on 3.4.1 it emits `baselines[]`,
on 3.5.1 `profiles[]` — so a pipeline pinned to it silently changes artifact
across an image bump. On 3.5.1, `@1` and `@2` are byte-identical; from 3.8.0 there is
no `hdf@1` schema at all, and `--to hdf@1` maps to `hdf@2` with a notice.

### Three gates, each of which has failed silently in this estate

- `hdf convert` without `--no-validate`
- `hdf label` followed by `hdf label show | grep '^Component:'` — `label set`
  prints `Labels written` and writes a byte-identical file when the document has
  no components
- `hdf validate`

The exec step additionally fails the job on a missing or **zero-result**
artifact. A run that assessed nothing must not go green.

### The audit record

Written on every run — clean, failed, findings or none. Target, scan window,
scanner, profile and version, pipeline provenance, actor, converter, a sha256 of
the pre-conversion artifact, and outcome counts.

Two properties are deliberate: **absent is not empty** (an inapplicable field is
omitted, an undeterminable one is `null` with a reason), and the record **marks
which fields are corroborable** against systems the producer does not control.
An audit chain where every field is self-asserted is a story.

Schema authority: the shared evidence-store schema.

---

## Consuming this profile

Depend on it rather than forking, so you get fixes:

```yaml
depends:
  - name: cis-nginx-v3.0.0
    git: https://github.com/risk-sentinel/cis-nginx-baseline.git
    tag: v0.1.7
```

Then `include_controls 'cis-nginx-v3.0.0'` and supply your own inputs. Input overrides
reach the depended profile's controls, so your values win without editing
anything here.

## Contributing

Control logic changes belong here. `cinc-auditor check` only *loads* a profile —
it will not catch a resource that returns empty because an API call failed.
Anything touching `libraries/` needs a real `exec` against a real target before
it is trusted.

## License

Apache-2.0. See [LICENSE](LICENSE).
