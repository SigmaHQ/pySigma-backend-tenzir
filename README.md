![Tests](https://github.com/sigmahq/pySigma-backend-tenzir/actions/workflows/test.yml/badge.svg)
![Coverage Badge](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/andurin/6c91f50b8a7980cfce8fb7b1b86c2862/raw/SigmaHQ-pySigma-backend-tenzir.json)
![Status](https://img.shields.io/badge/Status-pre--release-orange)

# pySigma tenzir Backend

This is the Tenzir backend for pySigma. It provides the package `sigma.backends.tenzir` with the `TenzirTQL2Backend` class.

## Usage

This backend can, like other pySigma backends, be used either with sigma-cli or in your own code.

### Sigma CLI

```bash
$ sigma convert -t tenzir_tql2 proc_creation_win_xwizard_execution_non_default_location.yml 

Parsing Sigma rules  [####################################]  100%

where (Image.to_lower().ends_with("\\xwizard.exe") or OriginalFileName.to_lower() == "xwizard.exe") and not (Image.to_lower().starts_with("c:\\windows\\system32\\") or Image.to_lower().starts_with("c:\\windows\\syswow64\\") or Image.to_lower().starts_with("c:\\windows\\winsxs\\"))
```

### Python Programmatic

```python
from pathlib import Path
from sigma.backends.tenzir.tenzir_tql2 import TenzirTQL2Backend
from sigma.collection import SigmaCollection
from sigma.processing.resolver import ProcessingPipelineResolver

# Load rule file
sigma_rule_yaml = Path("proc_creation_win_xwizard_execution_non_default_location.yml").read_text()

# Create a Piperesolver instance for Sigma Processing Pipelines
piperesolver = ProcessingPipelineResolver()

# Add pipelines as needed to the resolver
# piperesolver.add_pipeline_class(sysmon_pipeline())

# Create Tenzir Backend instance
backend = TenzirTQL2Backend(resolved_pipeline)

# Load rule content as SigmaCollection
rules = SigmaCollection.from_yaml(sigma_rule_yaml)

# Let the backend convert the rule(s)
converted_rules = backend.convert(rules)

print(converted_rules)
```

## Value Types

The backend keeps the types of the Sigma rule and follows Tenzir's default typing.
Any type conversion of the data belongs in a preceding pipeline, not in the backend.

| Sigma value | Generated TQL |
|---|---|
| number (`4624`) | compared as number, never lowercased: `EventID == 4624` |
| string (`'4624'`, `foo`) | compared as string, case-insensitive via `to_lower()` |
| IPv4/IPv6 address (`192.168.1.1`, `::1`) | unquoted `ip` literal: `src_ip == 192.168.1.1` |
| `\|cidr` | `src_ip in 10.0.0.0/8` |

Lists with mixed types are split by type, e.g. `[4624, 'abc']` becomes
`(EventID == 4624 or _sigma_lower.EventID == "abc")`.

Lowercased field values are computed once per query into the record `_sigma_lower`
(`_sigma_lower = {EventID: EventID?.to_lower()}`), which is dropped after the filter. The field
name `_sigma_lower` is reserved: an event field with this name is overwritten and dropped.

IP detection uses only pure string parsing from Python's standard library
(`ipaddress`). No sockets, DNS or network access of any kind is performed.
Strings that only look like addresses (e.g. the version `2.4.31.566`) stay strings.
If a field is stored as a string in Tenzir but the rule contains an IP address, normalize
the field in a preceding pipeline, otherwise the comparison will not match.

## Keywords

Keyword (value-only) detections are searched case-insensitively in the JSON representation of the
event (`"value" in this.print_json().to_lower()`), so they also match field names. Keywords with
wildcards are not supported.

## Field Names

Field names whose dot-separated segments are not plain TQL identifiers (whitespace, `-`, leading `@` or
digits) or are reserved TQL keywords (e.g. `if`, `in`, `this`) are accessed by name, segment by segment:
`Image-Name` becomes `this["Image-Name"]?`, `a.b-c` becomes `this["a"]?["b-c"]?`.

## Negations

Most TQL functions and operators yield `null` instead of `false` for missing fields (e.g.
`f.ends_with("x")`, `"x" in f`, `f > 5`), and `where` drops events for which the condition is `null`.
Negated expressions therefore fall back to `false`, so events without the field match the negation like
in Sigma: `not ((f.ends_with("x")) else false)`.

## Advanced Configuration

### Field Existence Checks

The backend supports automatic field existence checks to ensure that fields exist (are not null) before checking their values. This is useful to avoid matching on undefined fields.

#### Disable Field Null Checks

Field null checks are enabled by default. To disable them:

```python
from sigma.backends.tenzir.tenzir_tql2 import TenzirTQL2Backend

backend = TenzirTQL2Backend()
backend.add_field_null_check = False
```

#### Behavior

When enabled, the backend automatically generates null existence checks for all unique fields used in the query. The checks are:

1. **Deduplicated**: Each field is checked only once, even if it appears multiple times in the detection rule
2. **Separated**: Null checks are output as separate `where` line before the main query
3. **Sorted**: Fields are sorted alphabetically for consistent output
4. **Semantics-preserving**: Only fields required by the whole condition are checked. Fields that only appear
   in a negated condition (e.g. `selection and not filter`), in an `or` over different fields or in an `or`
   with a branch that matches missing fields (`null` value, `|exists: false`, negation) can be missing in
   matching events and are therefore not checked.

**Example:**

Input Sigma rule:
```yaml
detection:
    sel:
        EventID: 4624
        ProcessName: "cmd.exe"
    condition: sel
```

Generated output:
```
where EventID != null and ProcessName != null
where EventID == 4624 and ProcessName.to_lower() == "cmd.exe"
```

This ensures that:
- EventID field must exist and equal 4624
- ProcessName field must exist and equal "cmd.exe"
- Records are only matched if both conditions are true

#### With Repeated Fields

The null checks are automatically deduplicated when the same field appears multiple times:

Input Sigma rule:
```yaml
detection:
    sel:
        EventID:
            - 4624
            - 4625
    condition: sel
```

Generated output:
```
where EventID != null
where EventID in [4624, 4625]
```

Note: The null check for `EventID` appears only once, not twice, even though it's referenced twice in the rule.

## Integration Tests

`tests/test_backend_tenzir_tql2_connect.py` runs converted queries in Tenzir. By default it uses a local
installation in `/opt/tenzir/bin/tenzir`. To use a Tenzir container instead, start one and set
`TENZIR_COMMAND`:

```bash
docker run -d --name tenzir --entrypoint sleep tenzir/tenzir infinity
TENZIR_COMMAND="docker exec tenzir tenzir" poetry run pytest
```

The tests are skipped if Tenzir is not available, unless `TENZIR_REQUIRED` is set, as in CI.

# Maintainer

This backend is currently maintained by:

* [Hendrik Baecker](https://github.com/andurin/)

# Copyright

Copyright (c) 2024-2026 DCSO GmbH
