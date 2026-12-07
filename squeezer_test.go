package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func hasRule(findings []Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestGCPPolicySqueezerAndFindings(t *testing.T) {
	var logDenied, logRead1, logRead2 GCPAuditLog
	logRead1.ProtoPayload.AuthenticationInfo.PrincipalEmail = "report-reader@prod.iam.gserviceaccount.com"
	logRead1.ProtoPayload.AuthorizationInfo = []GCPAuthorizationInfo{
		{Permission: "storage.objects.get", Granted: true},
	}
	logRead2.ProtoPayload.AuthenticationInfo.PrincipalEmail = "report-reader@prod.iam.gserviceaccount.com"
	logRead2.ProtoPayload.AuthorizationInfo = []GCPAuthorizationInfo{
		{Permission: "storage.objects.list", Granted: true},
	}
	// Denied permission MUST NOT be promoted into the squeezed custom role
	logDenied.ProtoPayload.AuthenticationInfo.PrincipalEmail = "report-reader@prod.iam.gserviceaccount.com"
	logDenied.ProtoPayload.AuthorizationInfo = []GCPAuthorizationInfo{
		{Permission: "compute.instances.delete", Granted: false},
	}

	req := GCPAnalyzeRequest{
		Policy: GCPPolicy{
			Bindings: []GCPBinding{
				{
					Role:    "roles/editor",
					Members: []string{"serviceAccount:report-reader@prod.iam.gserviceaccount.com"},
				},
				{
					Role:    "roles/iam.serviceAccountTokenCreator",
					Members: []string{"serviceAccount:report-reader@prod.iam.gserviceaccount.com"},
				},
				{
					Role:    "roles/storage.admin",
					Members: []string{"allUsers"},
				},
			},
		},
		AuditLogs: []GCPAuditLog{logRead1, logRead2, logDenied},
	}

	report := AnalyzeGCP(req)

	if !hasRule(report.Findings, "GCP_PRIMITIVE_ROLE") {
		t.Fatalf("expected GCP_PRIMITIVE_ROLE finding, got %+v", report.Findings)
	}
	if !hasRule(report.Findings, "GCP_PUBLIC_BINDING") {
		t.Fatalf("expected GCP_PUBLIC_BINDING finding, got %+v", report.Findings)
	}
	if !hasRule(report.Findings, "GCP_UNUSED_PRIVILEGE_ESCALATION") {
		t.Fatalf("expected GCP_UNUSED_PRIVILEGE_ESCALATION finding, got %+v", report.Findings)
	}

	if len(report.PrincipalReports) != 1 {
		t.Fatalf("expected 1 non-public principal report, got %d", len(report.PrincipalReports))
	}
	pr := report.PrincipalReports[0]
	wantPerms := []string{"storage.objects.get", "storage.objects.list"}
	if !slices.Equal(pr.RecommendedRole.IncludedPermissions, wantPerms) {
		t.Fatalf("expected squeezed perms %v, got %v", wantPerms, pr.RecommendedRole.IncludedPermissions)
	}
	if pr.ReductionPercent < 85.0 {
		t.Fatalf("expected >85%% privilege reduction, got %.1f%%", pr.ReductionPercent)
	}

	t.Logf("[TEST 1] GCP Squeezed %d -> %d permissions (%.1f%% reduction), caught public allUsers + escalation",
		pr.GrantedCount, pr.ObservedUsedCount, pr.ReductionPercent)
}

func TestAWSPolicySqueezerAndEscalation(t *testing.T) {
	req := AWSAnalyzeRequest{
		PrincipalARN: "arn:aws:iam::123456789012:role/data-worker",
		Policy: AWSPolicy{
			Version: "2012-10-17",
			Statement: []AWSStatement{
				{Effect: "Allow", Action: StringOrSlice{"*"}, Resource: StringOrSlice{"*"}},
				{Effect: "Allow", Action: StringOrSlice{"iam:PassRole", "iam:CreatePolicyVersion"}, Resource: StringOrSlice{"*"}},
			},
		},
		CloudTrailEvents: []AWSCloudTrailEvent{
			{EventSource: "s3.amazonaws.com", EventName: "GetObject"},
			{EventSource: "s3.amazonaws.com", EventName: "ListBucket"},
			{EventSource: "iam.amazonaws.com", EventName: "CreateUser", ErrorCode: "AccessDenied"},
		},
	}

	report := AnalyzeAWS(req)
	if !hasRule(report.Findings, "AWS_WILDCARD_ADMIN") || !hasRule(report.Findings, "AWS_PRIVILEGE_ESCALATION") {
		t.Fatalf("expected wildcard & escalation findings, got %+v", report.Findings)
	}

	wantActions := []string{"s3:GetObject", "s3:ListBucket"}
	if !slices.Equal(report.ObservedActions, wantActions) {
		t.Fatalf("expected observed actions %v, got %v", wantActions, report.ObservedActions)
	}
	if len(report.SqueezedPolicy.Statement) != 1 || !slices.Equal([]string(report.SqueezedPolicy.Statement[0].Action), wantActions) {
		t.Fatalf("unexpected squeezed AWS policy: %+v", report.SqueezedPolicy)
	}

	t.Logf("[TEST 2] AWS Squeezer -> %s", report.ReductionSummary)
}

func TestHTTPAnalyzeEndpoints(t *testing.T) {
	srv := httptest.NewServer(setupRouter())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/health")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health failed: %v %+v", err, resp)
	}
	resp.Body.Close()

	payload, _ := json.Marshal(GCPAnalyzeRequest{
		Policy: GCPPolicy{
			Bindings: []GCPBinding{{Role: "roles/editor", Members: []string{"user:dev@example.com"}}},
		},
	})
	postResp, err := http.Post(srv.URL+"/analyze/gcp", "application/json", bytes.NewReader(payload))
	if err != nil || postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /analyze/gcp failed: %v", err)
	}
	defer postResp.Body.Close()

	var out GCPAnalyzeReport
	if err := json.NewDecoder(postResp.Body).Decode(&out); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if out.Cloud != "gcp" || !hasRule(out.Findings, "GCP_PRIMITIVE_ROLE") {
		t.Fatalf("unexpected HTTP report: %+v", out)
	}
	t.Log("[TEST 3] HTTP /health & /analyze/gcp verified cleanly")
}
