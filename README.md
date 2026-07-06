# CVE Triage Tool

Python CLI and service for deciding whether a scanner-reported '(PURL, CVE)' pair is actually applicable to the installed package version.

The same triage engine is reused by:

- offline CLI
- FastAPI service
- async worker
- local SQLite demo
- production PostgreSQL/SQS deployment path

## Verdicts

Verdicts and Meanings :- 
'RELEVANT' --> Installed version is affected and no fixed version is installed.
'FALSE_POSITIVE' --> CVE is tracked for the package, but installed version is already fixed or outside affected range. 
'NOT_TRACKED' --> Data source has no record for this package/CVE combination.

## Implemented assessment scope

- PURL + CVE input from JSON or CSV
- OSV support for Maven, PyPI, npm, Go and similar application packages
- Alpine SecDB support for 'pkg:apk' PURLs
- Alpine 'secfixes' handling, including '0' as will-not-fix
- NVD severity/CVSS enrichment as an optional bonus flag
- Fixed-version suggestions in the output
- JSON and CSV output
- Unit tests with mocked external sources

## Production additions

- FastAPI API service
- Async bulk job model
- Worker process
- SQLAlchemy job store: SQLite locally, PostgreSQL in production
- SQS queue adapter
- JSON structured logging
- Health and readiness endpoints
- Dockerfile running as non-root user
- Docker Compose with PostgreSQL, API and worker
- PostgreSQL schema
- AWS Terraform reference: ALB, ECS Fargate, SQS + DLQ, Aurora PostgreSQL, S3, CloudWatch
- GitHub Actions CI

## Setup

'''bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -e ".[dev]"
'''

The quotes around '".[dev]"' are important in zsh.

## Test

'''bash
make test
'''

Expected:

'''text
.......................... [100%]
'''

## CLI usage

Run assessment input with live OSV and Alpine SecDB:

'''bash
cve-triage --input examples/assessment-input.csv --provider auto --output -
'''

Run with NVD severity:

'''bash
cve-triage --input examples/assessment-input.csv --provider auto --nvd-severity --output -
'''

Offline demo using the local test DB:

'''bash
cve-triage --input examples/input.json --provider local --vuln-db examples/vuln_db.json --output -
'''

CSV output:

'''bash
cve-triage --input examples/assessment-input.csv --provider auto --format csv --output result.csv
'''

## Service mode

Install API dependencies:

'''bash
python3 -m pip install -e ".[dev,api]"
'''

Run local API with SQLite:

'''bash
make api
'''

Run worker in another terminal:

'''bash
make worker
'''

Health/readiness:

'''bash
curl http://localhost:8000/health
curl http://localhost:8000/ready
'''

Synchronous single check:

'''bash
curl -s -X POST http://localhost:8000/triage \
  -H 'Content-Type: application/json' \
  -d '{"purl":"pkg:maven/net.minidev/json-smart@2.4.7","cve":"CVE-2023-1370"}'
'''

Bulk job:

'''bash
curl -s -X POST http://localhost:8000/triage/bulk \
  -H 'Content-Type: application/json' \
  -d '{"pairs":[{"purl":"pkg:maven/net.minidev/json-smart@2.4.7","cve":"CVE-2023-1370"}]}'
'''

Then check status and results:

'''bash
curl http://localhost:8000/jobs/<job_id>
curl http://localhost:8000/results/<job_id>
'''

## Docker local stack

'''bash
docker compose up --build
'''

This starts:

- PostgreSQL
- API container
- worker container

## Production environment variables

## Configuration

The service is configured through environment variables so the same container can run locally, in Docker Compose, or in AWS ECS.

| Variable                                                                                   | Purpose                                                                                                                                                 |
| ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CVE_TRIAGE_DATABASE_URL`                                                                  | Main database connection string used by SQLAlchemy. For example: `postgresql+psycopg://user:pass@host:5432/cvetriage`.                                  |
| `CVE_TRIAGE_DB_HOST`, `CVE_TRIAGE_DB_USER`, `CVE_TRIAGE_DB_PASSWORD`, `CVE_TRIAGE_DB_NAME` | Alternative database settings. These are useful in ECS when values are injected separately from AWS Secrets Manager.                                    |
| `CVE_TRIAGE_QUEUE_URL`                                                                     | SQS queue URL used by the worker. If this is not set, the worker falls back to local database polling mode.                                             |
| `AWS_REGION`                                                                               | AWS region used by the SQS client.                                                                                                                      |
| `CVE_TRIAGE_PROVIDER`                                                                      | Default vulnerability provider. In most cases this should be `auto`, so the service can route Alpine packages to SecDB and application packages to OSV. |
| `LOG_LEVEL`                                                                                | Application logging level. Defaults to `INFO`.                                                                                                          |


## Provider behavior

'--provider auto' routes by PURL type:

- 'pkg:apk/...' -> Alpine SecDB
- 'pkg:maven/...', 'pkg:pypi/...', 'pkg:npm/...', 'pkg:golang/...' -> OSV

For OSV, the tool first queries the package and installed version. It only marks the result relevant when the requested CVE appears in the returned vulnerability 'id' or 'aliases'. If not, it looks up the CVE directly to decide whether the package/CVE is tracked and whether the installed version is fixed.

For Alpine, the tool uses the distro qualifier, for example '?distro=alpine-3.21', and reads both 'main.json' and 'community.json'. If a CVE appears under fixed version 'X', installed versions lower than 'X' are treated as affected. Fixed version '0' means will-not-fix and is returned as 'RELEVANT' with a note.

## Repo Structure
https://github.com/rajuj0/cve_traiage_tool/blob/main/repo_structure
