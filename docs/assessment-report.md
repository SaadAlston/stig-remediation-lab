# Security Vulnerability Assessment Report

*Prepared for a fictional organization as part of a synthetic lab exercise. No
real client engagement, system, or scan result is represented.*

Assessment date: March 2025
Benchmark: DISA Windows 10 STIG v3r1

## 1. Executive summary

This assessment identified security weaknesses on a Windows virtual machine and
measured its configuration against a Department of Defense benchmark. The target
was hosted in Microsoft Azure and scanned over a private address using
credentialed access.

The host carried six critical and seven high severity findings, and passed 44.1%
of the applicable STIG checks. Exploitation of the identified vulnerabilities
could allow unauthorized access to data on the host. In a production setting that
carries breach notification, regulatory, and reputational consequences.

The findings are consistent with an unhardened default Windows installation. The
gap between that and the benchmark is the remediation work.

## 2. Methodology

| Item | Detail |
| --- | --- |
| Scanning tool | Tenable Nessus Professional |
| Scan type | Advanced Scan |
| Authentication | Credentialed, Windows account |
| Duration | Single day |
| Compliance benchmark | DISA Windows 10 STIG v3r1 |
| Target | Windows 10 VM, Microsoft Azure, private address |

Credentialed scanning was used because most STIG checks evaluate registry values
an unauthenticated scanner cannot read. An unauthenticated scan would have
reported a higher pass rate by failing to evaluate rather than by passing.

## 3. Findings

### 3.1 Vulnerability scan

56 findings on the assessed host.

| Severity | Count |
| --- | --- |
| Critical | 6 |
| High | 7 |
| Medium | 10 |
| Low | 1 |

**Outdated software.** Mozilla Firefox 110.0, a deprecated release, accounted for
a substantial share of the critical and high findings.

**Missing patches.** Several critical Windows security updates were absent.

**False positive.** Paint 3D was flagged as outdated. The application was not
installed on the host. Reported as a real finding, this would have sent someone to
remediate software that does not exist. Validating findings before they reach a
remediation queue is part of the assessment, not an optional step after it.

### 3.2 STIG compliance

| Metric | Result |
| --- | --- |
| Total checks | 261 |
| Non-compliant | 146 |
| Pass rate | 44.1% |

A 44.1% pass rate reflects a default installation rather than a hardened image.
This is the expected starting point, not an anomaly.

## 4. Recommendations

### Immediate

1. Remove Mozilla Firefox 110.0 and install a supported release.
2. Apply all outstanding Windows security updates.

### Ongoing

3. Move from on-request scanning to a recurring authenticated schedule.
   A point-in-time result describes one day and expires immediately.
4. Enable notifications for new findings and completed scans, so a result
   produces an action rather than waiting for someone to open the console.
5. Track the STIG pass rate as a trend over time. A single percentage answers
   nothing about whether the posture is improving or decaying.
6. Validate findings against installed inventory before they enter a remediation
   queue, as the Paint 3D result demonstrates.

## 5. Scope and limitations

Single host. Point-in-time. Three of the 261 checks were tracked in detail through
a remediation cycle; the remaining non-compliant items were recorded but not
remediated. No penetration testing, application testing, or network assessment was
performed.
