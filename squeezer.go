package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// StringOrSlice unmarshals AWS IAM JSON fields that may be either a single string or []string.
type StringOrSlice []string

func (s *StringOrSlice) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*s = []string{single}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err == nil {
		*s = multi
		return nil
	}
	return fmt.Errorf("expected string or []string")
}

type Finding struct {
	Severity string `json:"severity"`
	RuleID   string `json:"rule_id"`
	Target   string `json:"target"`
	Detail   string `json:"detail"`
}

// --- GCP Models ---

type GCPBinding struct {
	Role    string   `json:"role"`
	Members []string `json:"members"`
}

type GCPPolicy struct {
	Bindings []GCPBinding `json:"bindings"`
}

type GCPAuthorizationInfo struct {
	Permission string `json:"permission"`
	Granted    bool   `json:"granted"`
}

type GCPAuditLog struct {
	ProtoPayload struct {
		AuthenticationInfo struct {
			PrincipalEmail string `json:"principalEmail"`
		} `json:"authenticationInfo"`
		AuthorizationInfo []GCPAuthorizationInfo `json:"authorizationInfo"`
	} `json:"protoPayload"`
}

type GCPAnalyzeRequest struct {
	Policy    GCPPolicy     `json:"policy"`
	AuditLogs []GCPAuditLog `json:"audit_logs"`
}

type GCPCustomRole struct {
	RoleID              string   `json:"role_id"`
	Title               string   `json:"title"`
	Stage               string   `json:"stage"`
	IncludedPermissions []string `json:"includedPermissions"`
}

type GCPPrincipalReport struct {
	Principal           string        `json:"principal"`
	OriginalRoles       []string      `json:"original_roles"`
	GrantedCount        int           `json:"granted_count"`
	ObservedUsedCount   int           `json:"observed_used_count"`
	ReductionPercent    float64       `json:"reduction_percent"`
	RecommendedRole     GCPCustomRole `json:"recommended_custom_role"`
	RemovedRiskyPerms   []string      `json:"removed_risky_permissions"`
}

type GCPAnalyzeReport struct {
	Cloud            string               `json:"cloud"`
	Findings         []Finding            `json:"findings"`
	PrincipalReports []GCPPrincipalReport `json:"principal_reports"`
}

var gcpPredefinedRoleCatalog = map[string][]string{
	"roles/owner": {
		"resourcemanager.projects.get",
		"resourcemanager.projects.setIamPolicy",
		"iam.roles.create",
		"iam.roles.update",
		"iam.serviceAccounts.actAs",
		"iam.serviceAccounts.getAccessToken",
		"iam.serviceAccountKeys.create",
		"compute.instances.create",
		"compute.instances.delete",
		"compute.instances.get",
		"compute.instances.list",
		"compute.firewalls.create",
		"compute.firewalls.delete",
		"storage.buckets.create",
		"storage.buckets.delete",
		"storage.objects.create",
		"storage.objects.delete",
		"storage.objects.get",
		"storage.objects.list",
		"bigquery.datasets.delete",
		"bigquery.tables.getData",
	},
	"roles/editor": {
		"compute.instances.create",
		"compute.instances.delete",
		"compute.instances.get",
		"compute.instances.list",
		"compute.firewalls.create",
		"iam.serviceAccounts.actAs",
		"iam.serviceAccountKeys.create",
		"storage.buckets.create",
		"storage.buckets.delete",
		"storage.objects.create",
		"storage.objects.delete",
		"storage.objects.get",
		"storage.objects.list",
		"bigquery.datasets.delete",
		"bigquery.tables.getData",
		"run.services.create",
		"run.services.delete",
	},
	"roles/iam.serviceAccountTokenCreator": {
		"iam.serviceAccounts.get",
		"iam.serviceAccounts.getAccessToken",
		"iam.serviceAccounts.getOpenIdToken",
		"iam.serviceAccounts.implicitDelegation",
		"iam.serviceAccounts.signBlob",
		"iam.serviceAccounts.signJwt",
	},
	"roles/storage.admin": {
		"storage.buckets.create",
		"storage.buckets.delete",
		"storage.buckets.get",
		"storage.buckets.setIamPolicy",
		"storage.objects.create",
		"storage.objects.delete",
		"storage.objects.get",
		"storage.objects.list",
	},
}

var gcpEscalationPermissions = map[string]bool{
	"resourcemanager.projects.setIamPolicy": true,
	"iam.roles.update":                      true,
	"iam.serviceAccounts.actAs":             true,
	"iam.serviceAccounts.getAccessToken":    true,
	"iam.serviceAccountKeys.create":         true,
	"storage.buckets.setIamPolicy":          true,
}

func expandGCPRole(role string) []string {
	if perms, ok := gcpPredefinedRoleCatalog[role]; ok {
		return perms
	}
	return []string{role}
}

func AnalyzeGCP(req GCPAnalyzeRequest) GCPAnalyzeReport {
	findings := []Finding{}
	memberRoles := map[string]map[string]bool{}

	for _, b := range req.Policy.Bindings {
		if b.Role == "roles/owner" || b.Role == "roles/editor" {
			findings = append(findings, Finding{
				Severity: "HIGH",
				RuleID:   "GCP_PRIMITIVE_ROLE",
				Target:   b.Role,
				Detail:   fmt.Sprintf("Overly broad primitive role %s grants wide destructive and escalation rights.", b.Role),
			})
		}

		for _, m := range b.Members {
			if m == "allUsers" || m == "allAuthenticatedUsers" {
				findings = append(findings, Finding{
					Severity: "CRITICAL",
					RuleID:   "GCP_PUBLIC_BINDING",
					Target:   fmt.Sprintf("%s -> %s", b.Role, m),
					Detail:   fmt.Sprintf("Public member %q exposes resources to the internet.", m),
				})
			}
			if _, ok := memberRoles[m]; !ok {
				memberRoles[m] = map[string]bool{}
			}
			memberRoles[m][b.Role] = true
		}
	}

	// Collect only GRANTED permissions observed in Cloud Audit Logs per principal
	observedByPrincipal := map[string]map[string]bool{}
	for _, entry := range req.AuditLogs {
		email := strings.TrimSpace(entry.ProtoPayload.AuthenticationInfo.PrincipalEmail)
		if email == "" {
			continue
		}
		if _, ok := observedByPrincipal[email]; !ok {
			observedByPrincipal[email] = map[string]bool{}
		}
		for _, auth := range entry.ProtoPayload.AuthorizationInfo {
			if auth.Granted && auth.Permission != "" {
				observedByPrincipal[email][auth.Permission] = true
			}
		}
	}

	var members []string
	for m := range memberRoles {
		members = append(members, m)
	}
	sort.Strings(members)

	reports := []GCPPrincipalReport{}
	for _, member := range members {
		if member == "allUsers" || member == "allAuthenticatedUsers" {
			continue
		}

		rolesMap := memberRoles[member]
		var origRoles []string
		grantedSet := map[string]bool{}
		for r := range rolesMap {
			origRoles = append(origRoles, r)
			for _, p := range expandGCPRole(r) {
				grantedSet[p] = true
			}
		}
		sort.Strings(origRoles)

		// Match GCP principal format "serviceAccount:foo@..." or "user:alice@..."
		cleanEmail := member
		if idx := strings.Index(member, ":"); idx != -1 {
			cleanEmail = member[idx+1:]
		}
		usedSet := observedByPrincipal[cleanEmail]

		var minimalPerms []string
		var removedRisky []string
		for perm := range grantedSet {
			if usedSet[perm] {
				minimalPerms = append(minimalPerms, perm)
			} else if gcpEscalationPermissions[perm] {
				removedRisky = append(removedRisky, perm)
			}
		}
		sort.Strings(minimalPerms)
		sort.Strings(removedRisky)

		if len(removedRisky) > 0 {
			findings = append(findings, Finding{
				Severity: "HIGH",
				RuleID:   "GCP_UNUSED_PRIVILEGE_ESCALATION",
				Target:   member,
				Detail:   fmt.Sprintf("Principal holds %d unused escalation permissions: %s", len(removedRisky), strings.Join(removedRisky, ", ")),
			})
		}

		grantedCount := len(grantedSet)
		usedCount := len(minimalPerms)
		reduction := 0.0
		if grantedCount > 0 {
			reduction = float64(grantedCount-usedCount) / float64(grantedCount) * 100.0
			reduction = float64(int(reduction*10+0.5)) / 10.0
		}

		safeID := strings.NewReplacer("@", "_", ".", "_", "-", "_", ":", "_").Replace(cleanEmail)
		reports = append(reports, GCPPrincipalReport{
			Principal:         member,
			OriginalRoles:     origRoles,
			GrantedCount:      grantedCount,
			ObservedUsedCount: usedCount,
			ReductionPercent:  reduction,
			RecommendedRole: GCPCustomRole{
				RoleID:              "least_priv_" + safeID,
				Title:               "Least-Privilege Custom Role for " + cleanEmail,
				Stage:               "GA",
				IncludedPermissions: minimalPerms,
			},
			RemovedRiskyPerms: removedRisky,
		})
	}

	return GCPAnalyzeReport{
		Cloud:            "gcp",
		Findings:         findings,
		PrincipalReports: reports,
	}
}

// --- AWS Models ---

type AWSStatement struct {
	Sid      string        `json:"Sid,omitempty"`
	Effect   string        `json:"Effect"`
	Action   StringOrSlice `json:"Action"`
	Resource StringOrSlice `json:"Resource"`
}

type AWSPolicy struct {
	Version   string         `json:"Version"`
	Statement []AWSStatement `json:"Statement"`
}

type AWSCloudTrailEvent struct {
	EventSource string `json:"eventSource"`
	EventName   string `json:"eventName"`
	ErrorCode   string `json:"errorCode,omitempty"`
}

type AWSAnalyzeRequest struct {
	PrincipalARN     string               `json:"principal_arn"`
	Policy           AWSPolicy            `json:"policy"`
	CloudTrailEvents []AWSCloudTrailEvent `json:"cloudtrail_events"`
}

type AWSAnalyzeReport struct {
	Cloud            string    `json:"cloud"`
	PrincipalARN     string    `json:"principal_arn"`
	Findings         []Finding `json:"findings"`
	ObservedActions  []string  `json:"observed_actions"`
	SqueezedPolicy   AWSPolicy `json:"squeezed_policy"`
	ReductionSummary string    `json:"reduction_summary"`
}

var awsEscalationActions = map[string]bool{
	"iam:createpolicyversion": true,
	"iam:attachuserpolicy":    true,
	"iam:attachrolepolicy":    true,
	"iam:passrole":            true,
	"sts:assumerole":          true,
}

func AnalyzeAWS(req AWSAnalyzeRequest) AWSAnalyzeReport {
	findings := []Finding{}
	originalActionCount := 0

	for _, st := range req.Policy.Statement {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		for _, act := range st.Action {
			originalActionCount++
			lowerAct := strings.ToLower(act)
			if act == "*" || act == "*:*" {
				findings = append(findings, Finding{
					Severity: "CRITICAL",
					RuleID:   "AWS_WILDCARD_ADMIN",
					Target:   req.PrincipalARN,
					Detail:   "Policy allows wildcard Action '*' granting full administrative control.",
				})
				originalActionCount += 99 // Reflect effective wildcard blast radius
			} else if awsEscalationActions[lowerAct] {
				findings = append(findings, Finding{
					Severity: "HIGH",
					RuleID:   "AWS_PRIVILEGE_ESCALATION",
					Target:   act,
					Detail:   fmt.Sprintf("Policy grants sensitive privilege-escalation action %q.", act),
				})
			}
		}
	}

	usedSet := map[string]bool{}
	for _, ev := range req.CloudTrailEvents {
		if ev.ErrorCode != "" {
			continue
		}
		svc := strings.TrimSuffix(ev.EventSource, ".amazonaws.com")
		if svc != "" && ev.EventName != "" {
			usedSet[svc+":"+ev.EventName] = true
		}
	}

	observed := make([]string, 0, len(usedSet))
	for act := range usedSet {
		observed = append(observed, act)
	}
	sort.Strings(observed)

	squeezedStmts := []AWSStatement{}
	if len(observed) > 0 {
		squeezedStmts = append(squeezedStmts, AWSStatement{
			Sid:      "LeastPrivilegeObservedOnly",
			Effect:   "Allow",
			Action:   StringOrSlice(observed),
			Resource: StringOrSlice{"*"},
		})
	}

	return AWSAnalyzeReport{
		Cloud:           "aws",
		PrincipalARN:    req.PrincipalARN,
		Findings:        findings,
		ObservedActions: observed,
		SqueezedPolicy: AWSPolicy{
			Version:   "2012-10-17",
			Statement: squeezedStmts,
		},
		ReductionSummary: fmt.Sprintf("Reduced effective permissions from %d+ granted actions down to %d observed actions.", originalActionCount, len(observed)),
	}
}
