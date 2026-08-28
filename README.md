# stig-remediation-lab

A reproducible Windows STIG remediation lab. Baseline scan, deliberate regression,
scripted remediation, verification scan, and a report generated from the scan
export rather than transcribed by hand.

The scanning is the easy part. What this repo adds is the remediation as
idempotent scripts and the reporting as code, so the numbers in the assessment
come from the evidence file instead of someone reading a console and typing.

> **Synthetic lab.** Everything runs against a disposable Azure VM built for this
> exercise. Sample scan data uses the RFC 5737 documentation address range. No
> client, employer, or production system appears anywhere in this repository.

## Quickstart

The reporting tool runs with no Azure account, no Nessus license, and no Windows.

```
git clone https://github.com/SaadAlston/stig-remediation-lab.git
cd stig-remediation-lab
python -m pytest -q
python reporting/parse_nessus.py --input samples/sample-scan.nessus
```

Against a real export:

```
python reporting/parse_nessus.py --input scans/baseline.nessus --format markdown --reference-prefix WN10
```

## What is here

| Path | Contents |
| --- | --- |
| `remediation/` | Idempotent PowerShell fixing three STIG findings |
| `reporting/` | Parser turning a `.nessus` export into report numbers |
| `samples/` | Synthetic scan export for testing without a scanner |
| `tests/` | 18 tests covering the parser and its failure modes |
| `docs/` | The written assessment report |

## The lab

### Environment

A Windows 10 VM in Microsoft Azure is the target. Tenable Nessus Professional runs
on a separate system and scans the VM over a private address.

<!-- Insert architecture diagram -->

### Why credentialed scanning

An unauthenticated scan cannot read the registry values most STIG checks evaluate.
Run one and the compliance posture looks better than it is, because unreadable
checks do not report as failures. Every scan in this lab supplies Windows
credentials.

This is the single most common way a compliance scan produces a misleading number.

### Controls tracked

Three checks are followed through the full cycle:

| STIG ID | Check | Baseline | After regression | After remediation |
| --- | --- | --- | --- | --- |
| WN10-AU-000505 | Security event log size | Fail | Fail | Pass |
| WN10-SO-000025 | Guest account renamed | Fail | Fail | Pass |
| WN10-SO-000010 | Guest account disabled | Pass | Fail | Pass |

WN10-SO-000010 starts compliant deliberately. A lab that only fixes things never
demonstrates that the scanner detects a regression, which is the property you
actually depend on in continuous monitoring.

### Cycle

1. **Baseline.** Credentialed scan with the DISA Windows 10 STIG audit file.
2. **Regress.** Install a deprecated Firefox build. Enable the Guest account,
   failing WN10-SO-000010 on purpose.
3. **Rescan.** Confirm both changes are detected.
4. **Remediate.** Run `remediation/Invoke-Remediation.ps1`, remove the outdated
   software, and patch the host.
5. **Verify.** Rescan and confirm each tracked control passes and the finding
   count falls below baseline.

<!-- Insert scan screenshots at the matching steps -->

## Remediation scripts

Every script supports `-WhatIf` and is idempotent. Run them twice and the second
run reports already compliant rather than reapplying.

```powershell
cd remediation
.\Invoke-Remediation.ps1 -WhatIf     # report only
.\Invoke-Remediation.ps1 -Verbose    # apply
```

| Script | STIG IDs |
| --- | --- |
| `Set-EventLogSize.ps1` | WN10-AU-000505 |
| `Set-GuestAccount.ps1` | WN10-SO-000010, WN10-SO-000025 |
| `Invoke-Remediation.ps1` | Wrapper, runs both and summarizes |

One design note worth reading. `Set-GuestAccount.ps1` finds the account by its
well known relative identifier, RID 501, rather than by the name `Guest`. Looking
it up by name fails on a partially remediated host where the account was already
renamed, and silently reports success while fixing nothing.

## Reporting

`parse_nessus.py` reads a `.nessus` export and produces the severity breakdown,
compliance pass rate, and the list of non-compliant checks.

```
python reporting/parse_nessus.py --input scan.nessus                       # text
python reporting/parse_nessus.py --input scan.nessus --format markdown     # report section
python reporting/parse_nessus.py --input scan.nessus --format json         # machine readable
python reporting/parse_nessus.py --input scan.nessus --reference-prefix WN10
python reporting/parse_nessus.py --input scan.nessus --fail-under 80        # exit 1 below threshold
```

`--fail-under` makes this usable as a pipeline gate. A build that drops the
compliance pass rate below a threshold fails rather than merging quietly.

Two parsing decisions that matter:

**Compliance items are not vulnerabilities.** Nessus returns STIG results as
ReportItem elements in the Policy Compliance family. Counting them alongside CVE
findings inflates the vulnerability total. They are separated here.

**A WARNING result is not a pass.** Warnings are counted separately and appear in
the non-compliant list. Folding them into passed is the easiest way to overstate
a compliance posture.

## Assessment report

`docs/assessment-report.md` holds the written report: executive summary,
methodology, findings, and recommendations. It is written for a fictional
organization.

The finding worth noting is a false positive. Paint 3D was flagged as outdated on
a host where it was not installed. A scanner reporting 56 findings is not the same
as 56 problems, and separating the two is the work.

## Tests

```
python -m pytest -q
```

18 tests covering parsing, the compliance and vulnerability split, warning
handling, pass rate math including the empty case, reference filtering, all three
output formats, the threshold gate, and three malformed input paths.

The PowerShell is not unit tested. Testing it properly needs a Windows host with
Pester, which the CI here does not provide. Scripts were run manually against the
lab VM. Saying so is more useful than implying coverage that does not exist.

## Limits

- Built against DISA Windows 10 STIG v3r1 in 2025. Benchmark versions and CVE
  data have moved. The methodology is the durable part.
- Remediation covers three controls, not the full benchmark. The point is the
  cycle, not the coverage.
- The parser handles `.nessus` v2 exports. Qualys and CSV exports are not
  supported.

## License

MIT
