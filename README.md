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

# Maintainer

This backend is currently maintained by:

* [Hendrik Baecker](https://github.com/andurin/)

# Copyright

Copyright (c) 2024-2026 DCSO GmbH
