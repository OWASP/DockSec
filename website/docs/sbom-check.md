---
title: SBOM check
---

# Checking an SBOM against the minimum elements

An SBOM can be valid CycloneDX and still leave out what its reader needs: no
suppliers, no hashes, no statement of who produced it. `--sbom-check` writes the
SBOM and tells you which of the published minimum elements it is missing.

```bash
docksec --image-only -i myapp:latest --sbom-check
```

```text
SBOM minimum elements
  108 component(s) checked, including the image itself
  NTIA 2021  4 of 7 elements present
    FAIL  Supplier Name: 19% of components (21 of 108) have no supplier
          python:3.14-slim, debian@13.8, CacheControl@0.14.4, certifi@2026.10.23, distlib@0.4.4 +16 more
    pass  Component Name
    ...
```

It reads CycloneDX, the default format. With `--sbom-format spdx` it exits 2.

It checks two documents:

- [NTIA, The Minimum Elements For a Software Bill of Materials](https://www.ntia.gov/files/ntia/publications/sbom_minimum_elements_report.pdf)
  (July 2021)
- [CISA and partners, 2026 Minimum Elements for a Software Bill of Materials](https://www.ic3.gov/CSA/2026/260729.pdf)
  (July 2026). This is the final version of the draft published for comment in
  August 2025, and it replaces the NTIA document.

## Reading the result

- **pass** means the element is present: once for the SBOM, or on every
  component for the component elements.
- **FAIL** means it is absent, or that at least one component lacks it. The
  percentage says how many, and the line below names the first five.
- Every entry counts as a component, including the image itself and the entry
  for its operating system.
- A value of `unknown` counts as present. CISA asks authors to state unknown
  information explicitly rather than leave it out.

The check is about presence. It cannot tell whether a supplier is the right
one, and it does not judge how strong a hash algorithm is. A pass is not a
statement of regulatory compliance.

The result does not change the exit code. To act on it in CI, read `sbom_check`
from the `--json` payload, which lists every affected component:

```bash
docksec --image-only -i myapp:latest --sbom-check --json \
  | jq '.sbom_check.standards[] | {name, passed}'
```

## What is checked

Page numbers refer to the two documents above.

| Element | NTIA 2021 | CISA 2026 | CycloneDX field |
| --- | --- | --- | --- |
| Supplier / producer | p. 9 | p. 10-11 | `supplier`, `manufacturer`, `publisher`, `authors` or `author` of the component; for the image, also `metadata.supplier` or `metadata.manufacture` |
| Component name | p. 9 | p. 12 | `name` |
| Component version | p. 9-10 | p. 13 | `version` |
| Unique identifiers | p. 9-10 | p. 12 | `purl`, `cpe`, `swid`, `omniborId` or `swhid` |
| Dependency relationship | p. 9-10, 12 | p. 11 | an entry in `dependencies`, and something that includes the component |
| Hash value and algorithm | - | p. 11-12 | `hashes` |
| License | - | p. 12 | `licenses` |
| SBOM author | p. 9-10 | p. 8 | `metadata.authors` or `metadata.manufacturer`; NTIA also accepts a tool |
| Author signature | - | p. 8-9 | `signature` |
| Data format name and version | - | p. 9 | `bomFormat`, `specVersion` |
| Generation context | - | p. 9 | `metadata.lifecycles` |
| Timestamp | p. 9-10 | p. 9 | `metadata.timestamp`, with a UTC offset |
| Tool name and version | - | p. 9-10 | `metadata.tools` |
| SBOM version | - | p. 10 | `version` of the SBOM |

The practices in both documents, such as how often to publish an SBOM and how to
deliver it, cannot be read from a file and are not checked.

## What you can fix

DockSec reports gaps. It does not fill them in, because it would have to guess.

| Gap | Where it comes from | What helps |
| --- | --- | --- |
| Supplier, license or hash of a package | The package metadata inside the image. Debian packages, for example, name a maintainer, while many Python and npm packages do not | Usually nothing on your side. The package has to publish it |
| Supplier or version of the image | Trivy does not write them | Add them to the SBOM after generating it |
| Supplier, identifier, license or hash of the operating system | Trivy lists the operating system as an entry with only a name and a version | Expected on every image that has one |
| SBOM author, generation context | Neither Trivy nor DockSec knows who you are, and Trivy does not write the context | Add `metadata.authors` or `metadata.manufacturer`, and `metadata.lifecycles` |
| Author signature | The SBOM is not signed when it is written | Sign it last, since any later edit breaks the signature. A detached signature is not visible inside the file, so this element still shows as failed |
