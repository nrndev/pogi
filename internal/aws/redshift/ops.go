package redshift

// More operations: endpoint access, partners, custom domains, cluster and snapshot operations, and the
// ones for things pogi does not have (data shares, integrations, IAM Identity Center applications).

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/aws/rds"
	"github.com/nrndev/pogi/internal/core"
)

// ---- endpoint access ----

func (s *Service) endpoint(c *core.Ctx, name, format string) (*EndpointAccess, error) {
	if e := s.st.Extra.Endpoints[key(c, name)]; e != nil {
		return e, nil
	}
	return nil, fault("EndpointNotFound", 404, format, name)
}

func (s *Service) createEndpoint(c *core.Ctx, in *struct {
	ClusterIdentifier, ResourceOwner, EndpointName, SubnetGroupName string
	VpcSecurityGroupIds                                             []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.subnetGroup(c, in.SubnetGroupName); err != nil {
		return nil, err
	}
	cl, err := s.cluster(c, in.ClusterIdentifier)
	if err != nil {
		return nil, err
	}
	k := key(c, in.EndpointName)
	if s.st.Extra.Endpoints[k] != nil {
		return nil, fault("EndpointAlreadyExists", 400, "Endpoint %s already exists.", in.EndpointName)
	}
	name := strings.ToLower(in.EndpointName)
	e := &EndpointAccess{cl.ClusterIdentifier, in.ResourceOwner, strings.ToLower(in.SubnetGroupName), "active", name, time.Now().UTC(), cl.Pogi.HostPort,
		name + "-" + hash(name, 12) + "." + c.Region + ".redshift.amazonaws.com", sgs(in.VpcSecurityGroupIds), &VpcEndpoint{"vpce-0" + hash(name, 16), cl.VpcId, nil}}
	s.st.Extra.Endpoints[k] = e
	return rds.Clone(e), nil
}

func (s *Service) describeEndpoints(c *core.Ctx, in *struct {
	ClusterIdentifier, ResourceOwner, EndpointName, VpcId, Marker string
	MaxRecords                                                    int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.EndpointName != "" {
		if _, err := s.endpoint(c, in.EndpointName, "Endpoint %s can't be found"); err != nil {
			return nil, err
		}
	}
	var list []*EndpointAccess
	for k, e := range s.st.Extra.Endpoints {
		if mine(c, k) && (in.EndpointName == "" || e.EndpointName == strings.ToLower(in.EndpointName)) && (in.ClusterIdentifier == "" || e.ClusterIdentifier == strings.ToLower(in.ClusterIdentifier)) {
			list = append(list, e)
		}
	}
	list, marker, err := page(list, func(e *EndpointAccess) string { return e.EndpointName }, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	return map[string]any{"EndpointAccessList": listed(each(list, rds.Clone[EndpointAccess])), "Marker": marker}, nil
}

func (s *Service) modifyEndpoint(c *core.Ctx, in *struct {
	EndpointName        string
	VpcSecurityGroupIds []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.endpoint(c, in.EndpointName, "The endpoint name %s can't be found.")
	if err != nil {
		return nil, err
	}
	if in.VpcSecurityGroupIds != nil {
		e.VpcSecurityGroups = sgs(in.VpcSecurityGroupIds)
	}
	return rds.Clone(e), nil
}

func (s *Service) deleteEndpoint(c *core.Ctx, in *struct{ EndpointName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.endpoint(c, in.EndpointName, "The endpoint name %s can't be found.")
	if err != nil {
		return nil, err
	}
	delete(s.st.Extra.Endpoints, key(c, in.EndpointName))
	e.EndpointStatus = "deleting"
	return rds.Clone(e), nil
}

var accountRe = regexp.MustCompile(`^\d{12}$`)

func (s *Service) authorizeEndpoint(c *core.Ctx, in *struct {
	ClusterIdentifier, Account string
	VpcIds                     []string
	Force                      bool
}) (any, error) {
	if in.Account == c.Account {
		return nil, invalid("Specify an AWS account that is different from the current AWS account.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.ClusterIdentifier)
	if err != nil {
		return nil, err
	}
	k := key(c, cl.ClusterIdentifier+"/"+in.Account)
	if s.st.Extra.Auths[k] != nil && c.Op == "AuthorizeEndpointAccess" {
		return nil, fault("EndpointAuthorizationAlreadyExists", 400, "The authorization already exists.")
	}
	a := s.st.Extra.Auths[k]
	if a == nil {
		a = &EndpointAuth{Grantor: c.Account, Grantee: in.Account, ClusterIdentifier: cl.ClusterIdentifier, AuthorizeTime: time.Now().UTC(), ClusterStatus: status(cl.state()), AllowedAllVPCs: len(in.VpcIds) == 0}
		s.st.Extra.Auths[k] = a
	}
	a.Status = "Authorized"
	if c.Op == "RevokeEndpointAccess" {
		a.Status = "Revoking"
		delete(s.st.Extra.Auths, k)
	}
	a.AllowedVPCs = in.VpcIds
	return rds.Clone(a), nil
}

func (s *Service) describeEndpointAuth(c *core.Ctx, in *struct {
	ClusterIdentifier, Account, Marker string
	Grantee                            *bool
	MaxRecords                         int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.ClusterIdentifier != "" {
		if _, err := s.cluster(c, in.ClusterIdentifier); err != nil {
			return nil, err
		}
	}
	var list []*EndpointAuth
	for k, a := range s.st.Extra.Auths {
		if mine(c, k) && (in.ClusterIdentifier == "" || a.ClusterIdentifier == strings.ToLower(in.ClusterIdentifier)) && (in.Account == "" || a.Grantee == in.Account) {
			list = append(list, a)
		}
	}
	list, marker, err := page(list, func(a *EndpointAuth) string { return a.ClusterIdentifier + "/" + a.Grantee }, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	return map[string]any{"EndpointAuthorizationList": listed(each(list, rds.Clone[EndpointAuth])), "Marker": marker}, nil
}

// ---- partners ----

type partnerInput struct {
	AccountId, ClusterIdentifier, DatabaseName, PartnerName, Status, StatusMessage string
}

func (s *Service) partner(c *core.Ctx, in *partnerInput) (*Cluster, *Partner, string, error) {
	cl, err := s.cluster(c, in.ClusterIdentifier)
	if err != nil {
		return nil, nil, "", err
	}
	k := key(c, cl.ClusterIdentifier+"/"+in.DatabaseName+"/"+in.PartnerName)
	return cl, s.st.Extra.Partners[k], k, nil
}

func (s *Service) addPartner(c *core.Ctx, in *partnerInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, p, k, err := s.partner(c, in)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if p == nil {
		p = &Partner{DatabaseName: in.DatabaseName, PartnerName: in.PartnerName, Status: "Active", CreatedAt: now, UpdatedAt: now, Cluster: strings.ToLower(in.ClusterIdentifier)}
		s.st.Extra.Partners[k] = p
	}
	return map[string]string{"DatabaseName": p.DatabaseName, "PartnerName": p.PartnerName}, nil
}

func (s *Service) updatePartner(c *core.Ctx, in *partnerInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, p, _, err := s.partner(c, in)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fault("PartnerNotFound", 404, "Integration with the partner %s was not found.", in.PartnerName)
	}
	if c.Op == "DeletePartner" {
		delete(s.st.Extra.Partners, key(c, p.Cluster+"/"+p.DatabaseName+"/"+p.PartnerName))
	} else {
		p.Status, p.StatusMessage, p.UpdatedAt = in.Status, in.StatusMessage, time.Now().UTC()
	}
	return map[string]string{"DatabaseName": p.DatabaseName, "PartnerName": p.PartnerName}, nil
}

func (s *Service) describePartners(c *core.Ctx, in *partnerInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.ClusterIdentifier)
	if err != nil {
		return nil, err
	}
	var list []*Partner
	for k, p := range s.st.Extra.Partners {
		if mine(c, k) && p.Cluster == cl.ClusterIdentifier && (in.DatabaseName == "" || p.DatabaseName == in.DatabaseName) && (in.PartnerName == "" || p.PartnerName == in.PartnerName) {
			list = append(list, p)
		}
	}
	slices.SortFunc(list, func(a, b *Partner) int { return strings.Compare(a.PartnerName, b.PartnerName) })
	return map[string]any{"PartnerIntegrationInfoList": listed(each(list, rds.Clone[Partner]))}, nil
}

// ---- custom domains ----

func (s *Service) createDomain(c *core.Ctx, in *struct{ CustomDomainName, CustomDomainCertificateArn, ClusterIdentifier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.ClusterIdentifier)
	if err != nil {
		return nil, err
	}
	d := s.st.Extra.Domains[key(c, in.CustomDomainName)]
	if d != nil && c.Op == "CreateCustomDomainAssociation" {
		return nil, fault("CustomCnameAssociationFault", 400, "The custom domain name %s is already associated.", in.CustomDomainName)
	}
	if d == nil {
		d = &Domain{CustomDomainName: in.CustomDomainName, ClusterIdentifier: cl.ClusterIdentifier}
		s.st.Extra.Domains[key(c, in.CustomDomainName)] = d
	}
	d.CustomDomainCertificateArn, d.CustomDomainCertExpiryTime = in.CustomDomainCertificateArn, time.Now().UTC().AddDate(1, 0, 0)
	return map[string]any{"CustomDomainName": d.CustomDomainName, "CustomDomainCertificateArn": d.CustomDomainCertificateArn, "ClusterIdentifier": d.ClusterIdentifier,
		"CustomDomainCertExpiryTime": d.CustomDomainCertExpiryTime}, nil
}

func (s *Service) deleteDomain(c *core.Ctx, in *struct{ CustomDomainName, ClusterIdentifier string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.cluster(c, in.ClusterIdentifier); err != nil {
		return nil, err
	}
	delete(s.st.Extra.Domains, key(c, in.CustomDomainName))
	return nil, nil
}

func (s *Service) describeDomains(c *core.Ctx, in *struct {
	CustomDomainName, CustomDomainCertificateArn, Marker string
	MaxRecords                                           int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	type assoc struct {
		CustomDomainCertificateArn, CustomDomainCertificateExpiryDate string
		CertificateAssociations                                       []struct{ CustomDomainName, ClusterIdentifier string }
	}
	var list []*Domain
	for k, d := range s.st.Extra.Domains {
		if mine(c, k) && (in.CustomDomainName == "" || d.CustomDomainName == in.CustomDomainName) {
			list = append(list, d)
		}
	}
	if len(list) == 0 && in.CustomDomainName != "" {
		return nil, fault("CustomDomainAssociationNotFoundFault", 404, "There aren't any associations linked to the custom domain name %s.", in.CustomDomainName)
	}
	var out []map[string]any
	for _, d := range list {
		out = append(out, map[string]any{"CustomDomainCertificateArn": d.CustomDomainCertificateArn, "CustomDomainCertificateExpiryDate": d.CustomDomainCertExpiryTime,
			"CertificateAssociations": []struct{ CustomDomainName, ClusterIdentifier string }{{d.CustomDomainName, d.ClusterIdentifier}}})
	}
	return map[string]any{"Associations": listed(out)}, nil
}

// ---- cluster operations ----

func (s *Service) modifyIamRoles(c *core.Ctx, in *struct {
	ClusterIdentifier, DefaultIamRoleArn string
	AddIamRoles, RemoveIamRoles          []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.ClusterIdentifier)
	if err != nil {
		return nil, err
	}
	fresh := 0
	for i, r := range in.AddIamRoles {
		if !slices.ContainsFunc(cl.IamRoles, func(x IamRole) bool { return x.IamRoleArn == r }) && !slices.Contains(in.AddIamRoles[:i], r) {
			fresh++
		}
	}
	if have := len(cl.IamRoles); have+fresh > 50 { // the quota AWS documents and cannot raise
		return nil, invalid("Cluster already has %d IAM Roles. Only %d new IAM Role(s) may be added to this Cluster.", have, max(50-have, 0))
	}
	for _, r := range in.AddIamRoles {
		if !slices.ContainsFunc(cl.IamRoles, func(x IamRole) bool { return x.IamRoleArn == r }) {
			cl.IamRoles = append(cl.IamRoles, IamRole{r, "in-sync"})
		}
	}
	for _, r := range in.RemoveIamRoles {
		cl.IamRoles = slices.DeleteFunc(cl.IamRoles, func(x IamRole) bool { return x.IamRoleArn == r })
	}
	cl.DefaultIamRoleArn = cmp.Or(in.DefaultIamRoleArn, cl.DefaultIamRoleArn)
	cl.busyFor("modifying")
	return map[string]any{"Cluster": view(cl)}, nil
}

// clusterOp is an operation that checks the cluster is there and answers with it.
// ponytail: pogi has one container and no maintenance, key rotation or failover to run.
func (s *Service) clusterOp(c *core.Ctx, in *clusterInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.ClusterIdentifier)
	if err != nil {
		return nil, err
	}
	switch {
	case c.Op == "RotateEncryptionKey" && !cl.Encrypted:
		return nil, badState("The cluster %s is not encrypted.", cl.ClusterIdentifier)
	case cl.state() != "available":
		return nil, badState("The cluster %s is %s.", cl.ClusterIdentifier, status(cl.state()))
	case c.Op == "FailoverPrimaryCompute" && cl.MultiAZ != "Enabled":
		return nil, badState("You can't failover primary compute of your cluster now. Try again later.")
	}
	return map[string]any{"Cluster": view(cl)}, nil
}

const dbRevision = "1.0.434008"

func (s *Service) describeRevisions(c *core.Ctx, in *struct {
	ClusterIdentifier, Marker string
	MaxRecords                int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	type rev struct {
		ClusterIdentifier, CurrentDatabaseRevision string
		DatabaseRevisionReleaseDate                time.Time
		RevisionTargets                            []struct{ DatabaseRevision string }
	}
	var list []rev
	for k, cl := range s.st.Clusters {
		if mine(c, k) && (in.ClusterIdentifier == "" || cl.ClusterIdentifier == strings.ToLower(in.ClusterIdentifier)) {
			list = append(list, rev{cl.ClusterIdentifier, dbRevision, cl.ClusterCreateTime, nil})
		}
	}
	if in.ClusterIdentifier != "" && len(list) == 0 {
		return nil, fault("ClusterNotFound", 404, "Cluster %s not found.", in.ClusterIdentifier)
	}
	list, marker, err := page(list, func(r rev) string { return r.ClusterIdentifier }, in.Marker, in.MaxRecords)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ClusterDbRevisions": listed(list), "Marker": marker}, nil
}

func (s *Service) modifyRevision(c *core.Ctx, in *struct{ ClusterIdentifier, RevisionTarget string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.ClusterIdentifier)
	if err != nil {
		return nil, err
	}
	if cl.state() != "available" {
		return nil, badState("Cluster %s is not in available state.", cl.ClusterIdentifier)
	}
	if in.RevisionTarget == dbRevision || in.RevisionTarget == "1.0" {
		return nil, fault("ClusterOnLatestRevision", 400, "Modification of cluster-db-revision was skipped. The cluster is already on the requested db-revision.")
	}
	return nil, invalid("The requested database revision requires an intermediate upgrade. Use DescribeClusterDbRevisions to get the next available revision target.")
}

func (s *Service) modifyLakehouse(c *core.Ctx, in *struct{ ClusterIdentifier, LakehouseRegistration, CatalogName string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.ClusterIdentifier)
	if err != nil {
		return nil, err
	}
	st := map[string]string{"Register": "Registering", "Deregister": "Deregistering"}[in.LakehouseRegistration]
	if st == "" {
		return nil, invalid("LakehouseRegistration must be Register or Deregister.")
	}
	return map[string]string{"ClusterIdentifier": cl.ClusterIdentifier, "LakehouseRegistrationStatus": st}, nil
}

func (s *Service) modifyAqua(c *core.Ctx, in *struct{ ClusterIdentifier, AquaConfigurationStatus string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Clusters[key(c, in.ClusterIdentifier)] == nil { // the retired operation fails closed, as AWS does
		return nil, core.Errorf(500, "InternalFailure", "An internal error has occurred. Please try your query again at a later time.")
	}
	return map[string]any{"AquaConfiguration": &AquaConfig{"auto", "disabled"}}, nil
}

func (s *Service) noResize(c *core.Ctx, in *clusterInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.ClusterIdentifier)
	if err != nil {
		return nil, err
	}
	if c.Op == "DescribeResize" {
		return nil, fault("ResizeNotFound", 404, "No Resize found for Cluster %s", cl.ClusterIdentifier)
	}
	return nil, fault("ResizeNotFound", 404, "A resize operation for cluster %s was not found.", cl.ClusterIdentifier)
}

func (s *Service) modifyMaintenance(c *core.Ctx, in *struct {
	ClusterIdentifier, DeferMaintenanceIdentifier string
	DeferMaintenance                              bool
	DeferMaintenanceDuration                      int
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cl, err := s.cluster(c, in.ClusterIdentifier)
	if err != nil {
		return nil, err
	}
	if in.DeferMaintenance && (in.DeferMaintenanceDuration < 1 || in.DeferMaintenanceDuration > 60) {
		return nil, invalid("DeferMaintenanceDuration must be between 1 and 60 days.")
	}
	return map[string]any{"Cluster": view(cl)}, nil
}

func (s *Service) getIdcToken(c *core.Ctx, in *struct{ ClusterIds []string }) (any, error) {
	return nil, fault("UnsupportedOperation", 400, "Request rejected: Not an IDC user acting")
}

func (s *Service) registerNamespace(c *core.Ctx, in *struct {
	NamespaceIdentifier struct {
		ProvisionedIdentifier struct{ ClusterIdentifier string }
		ServerlessIdentifier  struct{ NamespaceIdentifier, WorkgroupIdentifier string }
	}
	ConsumerIdentifiers []string
}) (any, error) {
	if id := in.NamespaceIdentifier.ProvisionedIdentifier.ClusterIdentifier; id != "" {
		s.mu.Lock()
		defer s.mu.Unlock()
		cl, err := s.cluster(c, id)
		if err != nil {
			return nil, err
		}
		switch cl.state() {
		case "creating":
			return nil, invalid("This cluster version doesn't support Register Namespace operation. Please upgrade to the latest cluster version.")
		case "available":
			cl.busyFor("modifying")
		default:
			return nil, badState("Cluster %s is not in available state.", cl.ClusterIdentifier)
		}
	}
	return map[string]string{"Status": onOff(c.Op == "RegisterNamespace", "Registering", "Deregistering")}, nil
}

// ---- things pogi does not have: data shares, integrations, IAM Identity Center applications ----

const noShare = "The data share isn't available because it doesn't exist."

func (s *Service) shareOp(c *core.Ctx, in *struct{ DataShareArn, ConsumerIdentifier string }) (any, error) {
	if c.Op == "AuthorizeDataShare" || c.Op == "DeauthorizeDataShare" {
		if !accountRe.MatchString(in.ConsumerIdentifier) && !strings.HasPrefix(in.ConsumerIdentifier, "ADX") {
			return nil, invalid("The consumer identifier isn't valid.")
		}
	}
	return nil, fault("InvalidDataShareFault", 400, noShare)
}

func (s *Service) describeShares(c *core.Ctx, in *struct {
	DataShareArn, ProducerArn, ConsumerArn, Marker string
	MaxRecords                                     int
}) (any, error) {
	if in.ProducerArn != "" || in.ConsumerArn != "" {
		return nil, fault("InvalidNamespaceFault", 400, "The namespace isn't valid because the namespace doesn't exist. Provide a valid namespace.")
	}
	if in.DataShareArn != "" {
		return nil, fault("InvalidDataShareFault", 400, "The datashare Amazon Resource Name (ARN) isn't valid because the ARN doesn't exist. Use a valid datashare ARN.")
	}
	return map[string]any{"DataShares": listed[struct{}](nil)}, nil
}

var integrationSource = regexp.MustCompile(`^arn:aws[a-z\-]*:(s3|dynamodb):.*:.*:[a-zA-Z0-9._\-\/]+$`)

func (s *Service) createIntegration(c *core.Ctx, in *struct{ SourceArn, TargetArn, IntegrationName string }) (any, error) {
	if !integrationSource.MatchString(in.SourceArn) {
		return nil, core.Errorf(400, "ValidationError", "1 validation error detected: Value '%s' at 'sourceArn' failed to satisfy constraint: Member must satisfy regular expression pattern: %s",
			in.SourceArn, `^arn:aws[a-z\-]*:(s3|dynamodb):.*:.*:[a-zA-Z0-9._\-\/]+$`)
	}
	return nil, fault("IntegrationSourceNotFoundFault", 404, "The specified source %s can't be found.", in.SourceArn)
}

func (s *Service) noIntegration(c *core.Ctx, in *struct{ IntegrationArn string }) (any, error) {
	return nil, fault("IntegrationNotFoundFault", 404, "The requested integration doesn't exist.")
}

func (s *Service) describeIntegrations(c *core.Ctx, in *struct {
	IntegrationArn, Marker string
	MaxRecords             int
}) (any, error) {
	if in.IntegrationArn != "" {
		return nil, fault("IntegrationNotFoundFault", 404, "The requested integration doesn't exist.")
	}
	return map[string]any{"Integrations": listed[struct{}](nil)}, nil
}

func (s *Service) describeInbound(c *core.Ctx, in *struct {
	IntegrationArn, TargetArn, Marker string
	MaxRecords                        int
}) (any, error) {
	if in.IntegrationArn != "" {
		return nil, fault("IntegrationNotFoundFault", 404, "The requested integration doesn't exist.")
	}
	return map[string]any{"InboundIntegrations": listed[struct{}](nil)}, nil
}

func (s *Service) idcDenied(c *core.Ctx, in *struct{ IdcInstanceArn string }) (any, error) {
	instance := in.IdcInstanceArn[strings.LastIndex(in.IdcInstanceArn, "/")+1:]
	who := cmp.Or(c.Principal, "arn:aws:iam::"+c.Account+":root")
	return nil, fault("DependentServiceAccessDenied", 403, "User: %s is not authorized to perform: sso:CreateApplication on resource: arn:aws:sso::*:application/%s/* because no resource-based policy allows the sso:CreateApplication action (Service: SsoAdmin, Status Code: 400, Request ID: %s) (SDK Attempt Count: 1)", who, instance, c.RequestID)
}

func (s *Service) describeIdc(list, kind string) core.Handler {
	return func(c *core.Ctx, decode func(any) error) (any, error) {
		var in struct{ RedshiftIdcApplicationArn, Qev2IdcApplicationArn string }
		if err := decode(&in); err != nil {
			return nil, err
		}
		if arn := cmp.Or(in.RedshiftIdcApplicationArn, in.Qev2IdcApplicationArn); arn != "" {
			return nil, idcMissing(kind, arn, c.Op)
		}
		return map[string]any{list: listed[struct{}](nil)}, nil
	}
}

// idcMissing is the error of an IAM Identity Center application that is not there; pogi has none.
func idcMissing(kind, arn, op string) error {
	if kind == "Qev2IdcApplication" {
		msg := "The Qev2IdcApplication you specified doesn't exist."
		if op == "ModifyQev2IdcApplication" {
			msg = "The Qev2IdcApplication you specified doesn't exist or the status isn't Completed."
		}
		return fault("Qev2IdcApplicationNotExists", 404, "%s", msg)
	}
	return fault("RedshiftIdcApplicationNotExists", 404, "The RedshiftIdcApplication with the ARN %s wasn't found.", arn)
}

func idcMissingOp(kind string) core.Handler {
	return func(c *core.Ctx, decode func(any) error) (any, error) {
		var form struct{ RedshiftIdcApplicationArn, Qev2IdcApplicationArn string }
		if err := decode(&form); err != nil {
			return nil, err
		}
		return nil, idcMissing(kind, cmp.Or(form.RedshiftIdcApplicationArn, form.Qev2IdcApplicationArn), c.Op)
	}
}

func (s *Service) listRecommendations(c *core.Ctx, in *struct {
	ClusterIdentifier, NamespaceArn, NextToken string
	MaxRecords                                 int
}) (any, error) {
	if in.MaxRecords != 0 {
		return nil, invalid("Invalid value for max records. Must be between 0 and 0")
	}
	if in.ClusterIdentifier != "" {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, err := s.cluster(c, in.ClusterIdentifier); err != nil {
			return nil, err
		}
	}
	return map[string]any{"Recommendations": listed[struct{}](nil)}, nil
}
