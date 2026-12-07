# GCP & AWS IAM Policy Squeezer (Go)

A zero-dependency **Go** cloud security analyzer and least-privilege policy synthesizer for **Google Cloud Platform (GCP)** and **AWS**. Compares bloated IAM bindings and policies against real Cloud Audit Logs and CloudTrail activity, flags public exposure and privilege-escalation paths, and generates minimal Custom Roles and Least-Privilege Policies.

## Security Analysis & Least-Privilege Controls

* **GCP Public Exposure & Primitive Role Detection:** Flags `allUsers` and `allAuthenticatedUsers` bindings (`CRITICAL`) and CIS-flagged primitive roles `roles/owner` and `roles/editor` (`HIGH`).
* **GCP Privilege-Escalation Auditing:** Identifies unused high-risk permissions such as `resourcemanager.projects.setIamPolicy`, `iam.serviceAccounts.actAs`, `iam.serviceAccounts.getAccessToken`, `iam.roles.update`, and `iam.serviceAccountKeys.create`.
* **Denied-Action Protection:** Strictly promotes permissions observed with `granted: true` in Cloud Audit Logs (`protoPayload.authorizationInfo`)—and skips AWS CloudTrail events with `errorCode`—ensuring denied attacks are never accidentally granted.
* **AWS Wildcard & Escalation Detection:** Flags `Action: "*"` (`AWS_WILDCARD_ADMIN`) and sensitive actions (`iam:PassRole`, `iam:CreatePolicyVersion`, `iam:AttachUserPolicy`, `sts:AssumeRole`).
* **Automated Blast-Radius Reduction:** Synthesizes minimal GCP `CustomRole` (`includedPermissions`) and AWS IAM JSON statements, reporting exact permission-reduction percentages.

## API Endpoints

* `GET /health` — Health check and supported clouds (`gcp`, `aws`)
* `POST /analyze/gcp` — Audits GCP IAM policy bindings + Cloud Audit Logs and returns findings + squeezed Custom Role
* `POST /analyze/aws` — Audits AWS IAM policy + CloudTrail events and returns findings + squeezed IAM Policy

## Project Files

* `squeezer.go` — GCP & AWS IAM policy parser, role catalog expander, escalation detector, and policy synthesizer
* `main.go` — Standard-library Go HTTP server with `1 MB` request size limits (`MaxBytesReader`) and graceful shutdown
* `squeezer_test.go` — Unit and HTTP tests covering GCP (`23 -> 2` permissions, `91.3%` reduction), AWS (`102+ -> 2` actions), and denied-event filtering
* `Dockerfile` — Multi-stage build into Google Distroless (`gcr.io/distroless/static-debian12:nonroot`)

## Local Verification

    go test -v ./...

Verified output:

    [TEST 1] GCP Squeezed 23 -> 2 permissions (91.3% reduction), caught public allUsers + escalation
    [TEST 2] AWS Squeezer -> Reduced effective permissions from 102+ granted actions down to 2 observed actions.
    [TEST 3] HTTP /health & /analyze/gcp verified cleanly
    PASS
