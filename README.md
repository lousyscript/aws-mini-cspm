# aws-mini-cspm

![tests](https://github.com/lousyscript/aws-mini-cspm/actions/workflows/tests.yml/badge.svg)

A small, **read-only** AWS misconfiguration scanner written in Python with boto3. It checks S3, EC2 security groups and IAM for the mistakes I made on purpose in my [earlier AWS labs](https://github.com/lousyscript), and writes a JSON report.

It is a learning project, not a replacement for commercial CSPM tools or for mature open-source scanners like Prowler.

## Why I built it

My other repos show how to **prevent** misconfigurations ([terraform-checkov-s3](https://github.com/lousyscript/terraform-checkov-s3), which scans code before deployment) and how to **investigate** them ([aws-cloudtrail-investigation](https://github.com/lousyscript/aws-cloudtrail-investigation)). This project covers the third part: **detecting** them in a live account.

## What it checks

| ID | Finding | Severity |
|---|---|---|
| S3-001 | Block Public Access is not fully enabled on a bucket | MEDIUM |
| S3-002 | Bucket policy allows public access | HIGH |
| EC2-001 | SSH (22) or RDP (3389) open to `0.0.0.0/0` or `::/0` | HIGH |
| EC2-002 | Security group allows all traffic from the internet | CRITICAL |
| IAM-001 | Root account has no MFA | CRITICAL |
| IAM-002 | Root account has access keys | CRITICAL |
| IAM-003 | User with console access and no MFA | HIGH |
| IAM-004 | Active access key older than 90 days | MEDIUM |
| IAM-005 | Customer-managed policy allowing `*` on `*` | HIGH |

## Quick start

**1. Create a read-only identity.** The scanner should never be able to change anything. In IAM, create a user (no console access), attach the AWS-managed **`SecurityAudit`** policy, create an access key, then:

![read-only proof](screenshots/05-read-only-proof.png)

```powershell
aws configure --profile cspm-scanner
```

You can prove it is read-only: a write call such as `aws s3 mb s3://some-new-bucket --profile cspm-scanner` should fail with `AccessDenied`.

**2. Install and run.**

```powershell
git clone https://github.com/lousyscript/aws-mini-cspm.git
cd aws-mini-cspm
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py --profile cspm-scanner
```

| Option | Default | Meaning |
|---|---|---|
| `--profile` | default credentials | AWS CLI profile to use |
| `--region` | `eu-north-1` | Region for S3 and EC2 checks (IAM is global) |
| `--output` | `report.json` | Where to write the JSON report |
| `--accepted` | `accepted-risks.toml` if it exists | File of accepted risks (see below) |
| `--fail-on` | off | Exit with code 1 if an active finding has this severity or higher (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) |

**Requires Python 3.11 or newer** (the accepted-risks file is read with the standard library's `tomllib`).

## Example

Output of a scan against a mock account containing deliberately insecure resources. Two findings (a test user without MFA and a scratch bucket) are listed in the accepted-risks file, so they appear under `accepted_risks` in the JSON report.

```
Scan finished: 5 finding(s), 2 accepted. Report written to sample-report/report.example.json
  CRITICAL: 1
  HIGH: 3
  MEDIUM: 1
[CRITICAL] IAM-001 root account: Root account has no MFA
[HIGH] S3-002 demo-public-bucket: Bucket policy allows public access
[HIGH] EC2-001 sg-... (demo-open-ssh): SSH (port 22) is open to the internet
[HIGH] IAM-005 demo-too-broad: Policy allows all actions on all resources
[MEDIUM] S3-001 demo-public-bucket: Block Public Access is not fully enabled
```

The full JSON is in [`sample-report/report.example.json`](sample-report/report.example.json). Each finding looks like this:

```json
{
  "check_id": "S3-001",
  "title": "Block Public Access is not fully enabled",
  "severity": "MEDIUM",
  "resource": "demo-public-bucket",
  "detail": "Settings off or missing: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets",
  "remediation": "Turn on all four Block Public Access settings for the bucket."
}
```



### Run against my own AWS account

For the public bucket, open SSH and wildcard policy checks, I created one deliberately insecure resource in my own account, confirmed the scanner flagged it, and deleted it. It also reported a real finding about my own account: a console user without MFA. The root account and access key age checks are covered by unit tests only.

![S3 findings](screenshots/01-s3-findings.png)

![EC2 finding](screenshots/02-ec2-finding.png)

![IAM findings](screenshots/03-iam-findings.png)

After deleting the test resources, the scanner reported 0 findings again:

![clean scan](screenshots/06-clean-scan.png)



## Accepted risks

Some findings are deliberate. In my lab account, for example, a test user has no MFA on purpose. Instead of ignoring those findings silently, list them in `accepted-risks.toml` with a written reason. The idea is the same as the `#checkov:skip` comments in my [terraform-checkov-s3](https://github.com/lousyscript/terraform-checkov-s3) repo.

```toml
[[accepted]]
check_id = "IAM-003"
resource = "demo-user"
reason = "Lab user with no production access; the root account has MFA"
expires = 2027-06-30
```

- `check_id` and `resource` must match a finding. `resource` can use `*`, for example `cspm-test-*`.
- `reason` is required. The scanner refuses to run if it is missing or empty.
- `expires` is optional, and is written **without quotes**. After that day the finding becomes active again and a warning is printed, so accepted risks get reviewed.
- Accepted findings move out of `findings` into a separate `accepted_risks` list in the report, together with their reason. They are never deleted from the report.
- An entry that matches nothing produces a note, so stale entries can be removed.

A starting point is in [`accepted-risks.example.toml`](accepted-risks.example.toml).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan finished (and, with `--fail-on`, no active finding at or above that severity) |
| 1 | `--fail-on` was set and an active finding is at or above that severity |
| 2 | The accepted-risks file could not be read |

This lets a pipeline fail a build on serious findings, for example `python main.py --profile cspm-scanner --fail-on HIGH`.

## Tests

The tests run against [moto](https://github.com/getmoto/moto), an in-memory fake of AWS, so they need no credentials, cost nothing, and can never touch a real account.

```powershell
pip install -r requirements-dev.txt
python -m pytest
```

![tests passing](screenshots/04-tests-passing.png)

## How it works

```
main.py                 command-line entry point, writes the report
cspm/models.py          the Finding data class
cspm/scanner.py         the list of checks and a function that runs them
cspm/checks/s3.py       S3 checks
cspm/checks/ec2.py      security group checks
cspm/checks/iam.py      IAM checks
tests/                  tests for every check
cspm/accepted.py        loads the accepted-risks file and applies it to findings
accepted-risks.example.toml   example accepted-risks file
```

A check is a function that takes a boto3 session and returns a list of `Finding` objects. To add one:

1. Write the function in `cspm/checks/`.
2. Add it to the `CHECKS` list in `cspm/scanner.py`.
3. Write a test with one failing case and one passing case.

Design choices:
- **Credentials are never in the code.** boto3 reads them from the named profile (or a role, when run on AWS).
- **Paginators** are used for calls that return results in pages, so resources beyond the first page are not missed.
- **A missing setting can be a finding.** A bucket with no Block Public Access configuration is reported as having nothing blocked.
- **One failure does not stop the scan.** An unreadable bucket produces a warning, and the scan continues.
- **Key IDs are masked** in reports (only the last 4 characters).

## Recent Scan Tests

To verify how the scanner behaves against live AWS misconfigurations—and how it handles accepted risks—I ran a set of scans against a deliberately exposed test bucket (`cspm-accepted`).

### 1. Clean baseline
Running the scanner against the account with no exposed buckets returns zero findings and exits cleanly with `29` passed.

![Scan with zero findings](screenshots/07-test-passed.png)

### 2. Detecting a public bucket policy
After creating a public S3 bucket (`cspm-accepted`), the scanner flagged **1 findings** (1 `HIGH` for Bucket policy allows public access) with `--fail-on HIGH` parameter and exits with code `1`.

![Scan detecting S3-002 public bucket policy](screenshots/08-s3-before-accept.png)

### 3. Failing the build on high-severity findings
When the scanner is configured to fail on `HIGH` severity findings, the same misconfigured bucket triggers a non-zero exit code (`1`), which is what allows a CI/CD pipeline like GitHub Actions to automatically block insecure deployments.

![Scan after accepting S3-002 public bucket policy](screenshots/09-s3-after-accept.png)


## Safety notes

- Use a **read-only** identity such as `SecurityAudit`, and never give the scanner write permissions.
- **Never commit** AWS keys or real reports. `report.json` is in `.gitignore` because it contains resource names that may include account details.
- Only scan accounts you own or are authorized to assess.

## Limitations

- Scans **one region** at a time for S3 and EC2 checks
- Does not check inline IAM policies, or AWS-managed `AdministratorAccess` attached to users
- Flags a security group even if nothing uses it, so it cannot tell whether an instance is really exposed
- Covers only S3, EC2 security groups and IAM

## Roadmap

- CIS AWS Foundations Benchmark mapping for each finding
- HTML report
- Multi-region scanning
- More checks: CloudTrail, EBS encryption, RDS public access
- Use an assumed role with temporary credentials instead of a long-lived key

## License

MIT
