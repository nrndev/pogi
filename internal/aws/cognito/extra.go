package cognito

import (
	"cmp"
	"encoding/base64"
	"encoding/csv"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// This file holds the pool-level extras of the API: terms, user import jobs, app client secrets, UI
// customization, managed login branding, risk and log delivery settings, replicas, provisioned limits,
// user settings, devices, auth factors and auth events. They keep state in the pool and fail as AWS does.

// ownURL is an address pogi serves, on a *.localhost name like pogi's other published addresses.
func ownURL(c *core.Ctx, path string) string {
	u, err := url.Parse(c.Host)
	if err != nil || u.Host == "" {
		return "https://assets.cognito-idp.localhost/_aws/cognito-idp" + path
	}
	host := "assets.cognito-idp.localhost" // three labels: a wildcard covers one label, and some clients refuse *.localhost
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	return u.Scheme + "://" + host + "/_aws/cognito-idp" + path
}

// assets serves what the published addresses point at: a pool's custom CSS, and the upload of an import CSV.
func (s *Service) assets(w http.ResponseWriter, r *http.Request) bool {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case len(parts) == 7 && parts[0] == "ui" && parts[4] == "assets" && r.Method == http.MethodGet:
		if p := s.st.Pools[parts[1]]; p != nil && p.UI[parts[2]] != nil && p.UI[parts[2]].CSSVersion == parts[3] {
			switch {
			case parts[5] == "CSS" && parts[6] == "custom-css.css":
				w.Header().Set("Content-Type", "text/css")
				io.WriteString(w, p.UI[parts[2]].CSS)
				return true
			case parts[5] == "ASSETS" && len(p.UIImages[parts[2]]) > 0:
				w.Header().Set("Content-Type", http.DetectContentType(p.UIImages[parts[2]]))
				w.Write(p.UIImages[parts[2]])
				return true
			}
		}
	case len(parts) == 3 && parts[0] == "import" && r.Method == http.MethodPut:
		if p := s.st.Pools[parts[1]]; p != nil && p.Imports[parts[2]] != nil && p.Imports[parts[2]].Status == "Created" {
			b, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return true
			}
			p.Imports[parts[2]].CSV = string(b)
			return true
		}
	default:
		return false
	}
	http.NotFound(w, r)
	return true
}

func noClientIn(client, pool string) error {
	return core.Errorf(400, "ResourceNotFoundException", "User pool client %s does not exist in user pool %s.", client, pool)
}

// ---- terms ----

// Terms is one terms document of an app client (API shape).
type Terms struct {
	TermsId, UserPoolId, ClientId, TermsName, TermsSource, Enforcement string
	Links                                                              map[string]string
	CreationDate, LastModifiedDate                                     core.Time
}

type termsInput struct {
	UserPoolId, ClientId, TermsId, TermsName, TermsSource, Enforcement string
	Links                                                              map[string]string
	MaxResults                                                         int
	NextToken                                                          string
}

func errNoTerms() error {
	return core.Errorf(400, "ResourceNotFoundException", "Terms does not exist.")
}

func (p *Pool) termsNamed(client, name string) *Terms {
	for _, t := range p.Terms {
		if t.ClientId == client && t.TermsName == name {
			return t
		}
	}
	return nil
}

func errTermsExist(name, client string) error {
	return core.Errorf(400, "TermsExistsException", "Terms with name %s already exists for Client %s.", name, client)
}

func (s *Service) createTerms(c *core.Ctx, in *termsInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, cl, err := s.poolClient(in.UserPoolId, in.ClientId)
	if err != nil {
		return nil, err
	}
	if p.termsNamed(cl.ClientId, in.TermsName) != nil {
		return nil, errTermsExist(in.TermsName, cl.ClientId)
	}
	now := core.Time(time.Now())
	t := &Terms{TermsId: core.UUID(), UserPoolId: p.ID, ClientId: cl.ClientId, TermsName: in.TermsName, TermsSource: in.TermsSource,
		Enforcement: in.Enforcement, Links: orMap(in.Links), CreationDate: now, LastModifiedDate: now}
	if p.Terms == nil {
		p.Terms = map[string]*Terms{}
	}
	p.Terms[t.TermsId] = t
	return map[string]any{"Terms": t}, nil
}

func (s *Service) terms(in *termsInput) (*Pool, *Terms, error) {
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, nil, err
	}
	if t := p.Terms[in.TermsId]; t != nil {
		return p, t, nil
	}
	return nil, nil, errNoTerms()
}

func (s *Service) describeTerms(c *core.Ctx, in *termsInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, t, err := s.terms(in)
	if err != nil {
		return nil, err
	}
	return map[string]any{"Terms": t}, nil
}

func (s *Service) describeTermsByClient(c *core.Ctx, in *termsInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, cl, err := s.poolClient(in.UserPoolId, in.ClientId)
	if err != nil {
		return nil, err
	}
	t := p.termsNamed(cl.ClientId, in.TermsName)
	if t == nil {
		return nil, errNoTerms()
	}
	return map[string]any{"Terms": t}, nil
}

func (s *Service) updateTerms(c *core.Ctx, in *termsInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, t, err := s.terms(in)
	if err != nil {
		return nil, err
	}
	if o := p.termsNamed(t.ClientId, in.TermsName); in.TermsName != "" && o != nil && o != t {
		return nil, errTermsExist(in.TermsName, t.ClientId)
	}
	t.TermsName = cmp.Or(in.TermsName, t.TermsName)
	t.TermsSource = cmp.Or(in.TermsSource, t.TermsSource)
	t.Enforcement = cmp.Or(in.Enforcement, t.Enforcement)
	if in.Links != nil {
		t.Links = in.Links
	}
	t.LastModifiedDate = core.Time(time.Now())
	return map[string]any{"Terms": t}, nil
}

func (s *Service) deleteTerms(c *core.Ctx, in *termsInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, t, err := s.terms(in)
	if err != nil {
		return nil, err
	}
	delete(p.Terms, t.TermsId)
	return nil, nil
}

func (s *Service) listTerms(c *core.Ctx, in *termsInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	ids, next := page(core.SortedKeys(p.Terms), in.NextToken, in.MaxResults)
	out := []map[string]any{}
	for _, id := range ids {
		t := p.Terms[id]
		out = append(out, map[string]any{"TermsId": t.TermsId, "TermsName": t.TermsName, "Enforcement": t.Enforcement,
			"CreationDate": t.CreationDate, "LastModifiedDate": t.LastModifiedDate})
	}
	return withNext(map[string]any{"Terms": out}, "NextToken", next), nil
}

// ---- user import jobs ----

// ImportJob is a user import job (API shape). pogi keeps the job but does not read an uploaded CSV file.
type ImportJob struct {
	JobName, JobId, UserPoolId, Status, CloudWatchLogsRoleArn string
	PreSignedUrl                                              string    `json:",omitempty"`
	PasswordHashingAlgorithm                                  string    `json:",omitempty"`
	CreationDate, StartDate, CompletionDate                   core.Time `json:",omitzero"`
	ImportedUsers, SkippedUsers, FailedUsers                  int
	CompletionMessage                                         string `json:",omitempty"`
	CSV                                                       string `json:"-"` // the uploaded file
}

type importInput struct {
	UserPoolId, JobId, JobName, CloudWatchLogsRoleArn, PasswordHashingAlgorithm string
	MaxResults                                                                  int
	PaginationToken                                                             string
}

func (s *Service) createUserImportJob(c *core.Ctx, in *importInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	j := &ImportJob{JobName: in.JobName, JobId: "import-" + core.RandString(10, core.AlphaNum), UserPoolId: p.ID, Status: "Created",
		CloudWatchLogsRoleArn: in.CloudWatchLogsRoleArn, PasswordHashingAlgorithm: in.PasswordHashingAlgorithm, CreationDate: core.Time(time.Now())}
	if p.Imports == nil {
		p.Imports = map[string]*ImportJob{}
	}
	p.Imports[j.JobId] = j
	shown := *j
	shown.PreSignedUrl = ownURL(c, "/import/"+p.ID+"/"+j.JobId)
	return map[string]any{"UserImportJob": shown}, nil
}

func (s *Service) importJob(in *importInput) (*ImportJob, error) {
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	if j := p.Imports[in.JobId]; j != nil {
		return j, nil
	}
	return nil, core.Errorf(400, "ResourceNotFoundException", "The import job %s does not exist", in.JobId)
}

func (s *Service) describeUserImportJob(c *core.Ctx, in *importInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, err := s.importJob(in)
	if err != nil {
		return nil, err
	}
	return map[string]any{"UserImportJob": j}, nil
}

func (s *Service) listUserImportJobs(c *core.Ctx, in *importInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	ids, next := page(core.SortedKeys(p.Imports), in.PaginationToken, in.MaxResults)
	out := []*ImportJob{}
	for _, id := range ids {
		out = append(out, p.Imports[id])
	}
	return withNext(map[string]any{"UserImportJobs": out}, "PaginationToken", next), nil
}

// startUserImportJob reads the uploaded CSV and creates its users (status RESET_REQUIRED, as AWS imports them),
// all at once: a job goes from Created to Succeeded without the steps between.
func (s *Service) startUserImportJob(c *core.Ctx, in *importInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, err := s.importJob(in)
	if err != nil {
		return nil, err
	}
	if j.Status != "Created" {
		return nil, core.Errorf(400, "PreconditionNotMetException", "Job has already been started. The specified job has a status of %s", j.Status)
	}
	if j.CSV == "" {
		return nil, core.Errorf(400, "PreconditionNotMetException", "No csv file was uploaded for %s", j.JobId)
	}
	p := s.st.Pools[j.UserPoolId]
	j.StartDate = core.Time(time.Now())
	rows, err := csv.NewReader(strings.NewReader(j.CSV)).ReadAll()
	name := -1
	if err == nil && len(rows) > 0 {
		name = slices.Index(rows[0], "cognito:username")
	}
	if name < 0 {
		j.Status, j.CompletionMessage = "Failed", "The CSV header must contain cognito:username"
	} else {
		for _, row := range rows[1:] {
			var attrs []Attr
			for i, h := range rows[0] {
				if i < len(row) && row[i] != "" && !strings.HasPrefix(h, "cognito:") && h != "password_hash" {
					attrs = append(attrs, Attr{h, row[i]})
				}
			}
			u, err := p.newUser(row[name], attrs)
			if err != nil {
				j.FailedUsers++
				continue
			}
			u.Status = "RESET_REQUIRED"
			p.Users[p.key(u.Username)] = u
			j.ImportedUsers++
		}
		j.Status = "Succeeded"
	}
	j.CompletionDate = core.Time(time.Now())
	return map[string]any{"UserImportJob": j}, nil
}

func (s *Service) stopUserImportJob(c *core.Ctx, in *importInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, err := s.importJob(in)
	if err != nil {
		return nil, err
	}
	return nil, core.Errorf(400, "PreconditionNotMetException", "Job is not running. The specified job has a status of %s", j.Status)
}

func (s *Service) getCSVHeader(c *core.Ctx, in *importInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	var head []string
	for _, a := range p.schema(false) {
		if a.Name != "sub" {
			head = append(head, a.Name)
		}
	}
	head = append(head, "cognito:mfa_enabled", "cognito:username", "password_hash")
	return map[string]any{"UserPoolId": p.ID, "CSVHeader": head}, nil
}

// ---- app client secrets ----

// ClientSecret is one secret of an app client (API shape). A client holds at most two.
type ClientSecret struct {
	ClientSecretId, ClientSecretValue string
	ClientSecretCreateDate            core.Time
}

type secretInput struct {
	UserPoolId, ClientId, ClientSecret, ClientSecretId, NextToken string
}

// secretsOf lists a client's secrets; a client made with GenerateSecret starts with one. Lock held.
func (p *Pool) secretsOf(cl *Client) []ClientSecret {
	if cl.ClientSecret != "" && p.Secrets[cl.ClientId] == nil {
		if p.Secrets == nil {
			p.Secrets = map[string][]ClientSecret{}
		}
		p.Secrets[cl.ClientId] = []ClientSecret{{ClientSecretId: cl.ClientId + "--" + strconv.FormatInt(time.Now().UnixMilli(), 10), ClientSecretValue: cl.ClientSecret, ClientSecretCreateDate: cl.CreationDate}}
	}
	return p.Secrets[cl.ClientId]
}

// secretClient finds the client of a secret call. A missing pool is worded with the client, as AWS does.
func (s *Service) secretClient(poolID, clientID string) (*Pool, *Client, error) {
	p, ok := s.st.Pools[poolID]
	if !ok {
		return nil, nil, noClientIn(clientID, poolID)
	}
	cl := p.Clients[clientID]
	if cl == nil {
		return nil, nil, errNoClient(clientID)
	}
	return p, cl, nil
}

func (s *Service) listUserPoolClientSecrets(c *core.Ctx, in *secretInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, cl, err := s.secretClient(in.UserPoolId, in.ClientId)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, x := range p.secretsOf(cl) {
		out = append(out, map[string]any{"ClientSecretId": x.ClientSecretId, "ClientSecretCreateDate": x.ClientSecretCreateDate})
	}
	return map[string]any{"ClientSecrets": out}, nil
}

func (s *Service) addUserPoolClientSecret(c *core.Ctx, in *secretInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, cl, err := s.secretClient(in.UserPoolId, in.ClientId)
	if err != nil {
		return nil, err
	}
	list := p.secretsOf(cl)
	if len(list) >= 2 {
		return nil, core.Errorf(400, "LimitExceededException", "Client secrets cannot exceed limit of 2 secrets.")
	}
	ms := time.Now().UnixMilli()
	for slices.ContainsFunc(list, func(s ClientSecret) bool { return s.ClientSecretId == cl.ClientId+"--"+strconv.FormatInt(ms, 10) }) {
		ms++ // ids are the client id and a millisecond stamp: keep them unique
	}
	x := ClientSecret{ClientSecretId: cl.ClientId + "--" + strconv.FormatInt(ms, 10), ClientSecretValue: cmp.Or(in.ClientSecret, core.RandString(51, lowerNum)),
		ClientSecretCreateDate: core.Time(time.Now())}
	p.Secrets[cl.ClientId] = append(list, x)
	// ponytail: sign-in checks the client's first secret only; a rotated secret is listed but not yet accepted there.
	d := map[string]any{"ClientSecretId": x.ClientSecretId, "ClientSecretCreateDate": x.ClientSecretCreateDate}
	if in.ClientSecret == "" { // a secret the caller chose is not sent back
		d["ClientSecretValue"] = x.ClientSecretValue
	}
	return map[string]any{"ClientSecretDescriptor": d}, nil
}

func (s *Service) deleteUserPoolClientSecret(c *core.Ctx, in *secretInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, cl, err := s.secretClient(in.UserPoolId, in.ClientId)
	if err != nil {
		return nil, err
	}
	list := p.secretsOf(cl)
	i := slices.IndexFunc(list, func(x ClientSecret) bool { return x.ClientSecretId == in.ClientSecretId })
	switch {
	case i < 0 && len(list) == 0:
		return nil, core.Errorf(400, "ResourceNotFoundException", "User pool client secret does not exist.")
	case i < 0:
		return nil, core.Errorf(400, "ResourceNotFoundException", "Client secret does not exist")
	}
	p.Secrets[cl.ClientId] = slices.Delete(slices.Clone(list), i, i+1)
	return nil, nil
}

// ---- UI customization ----

// UICustomization is the CSS (and image) of a hosted page for one app client, or ALL clients.
type UICustomization struct {
	UserPoolId, ClientId, CSS, CSSVersion string
	CSSUrl, ImageUrl                      string `json:",omitempty"`
}

type uiInput struct {
	UserPoolId, ClientId, CSS, ImageFile string
}

// uiKey checks the pool and client of a UI call and returns the key of the customization.
func (s *Service) uiKey(poolID, clientID string) (*Pool, string, error) {
	clientID = cmp.Or(clientID, "ALL")
	p, ok := s.st.Pools[poolID]
	if !ok {
		if clientID == "ALL" {
			return nil, "", core.Errorf(400, "ResourceNotFoundException", "User pool %s does not exist.", poolID)
		}
		return nil, "", noClientIn(clientID, poolID)
	}
	if clientID != "ALL" && p.Clients[clientID] == nil {
		return nil, "", errNoClient(clientID)
	}
	return p, clientID, nil
}

func (s *Service) getUICustomization(c *core.Ctx, in *uiInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, key, err := s.uiKey(in.UserPoolId, in.ClientId)
	if err != nil {
		return nil, err
	}
	if u := p.UI[key]; u != nil {
		return map[string]any{"UICustomization": u}, nil
	}
	return map[string]any{"UICustomization": map[string]any{}}, nil
}

func (s *Service) setUICustomization(c *core.Ctx, in *uiInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, key, err := s.uiKey(in.UserPoolId, in.ClientId)
	if err != nil {
		return nil, err
	}
	ver := time.Now().UTC().Format("20060102150405")
	u := &UICustomization{UserPoolId: p.ID, ClientId: key, CSS: in.CSS, CSSVersion: ver}
	if in.CSS != "" {
		u.CSSUrl = ownURL(c, "/ui/"+p.ID+"/"+key+"/"+ver+"/assets/CSS/custom-css.css")
	}
	delete(p.UIImages, key)
	if in.ImageFile != "" {
		img, err := base64.StdEncoding.DecodeString(in.ImageFile)
		if err != nil {
			return nil, invalid("ImageFile is not valid base64")
		}
		if p.UIImages == nil {
			p.UIImages = map[string][]byte{}
		}
		p.UIImages[key] = img
		u.ImageUrl = ownURL(c, "/ui/"+p.ID+"/"+key+"/"+ver+"/assets/ASSETS/logo")
	}
	if p.UI == nil {
		p.UI = map[string]*UICustomization{}
	}
	p.UI[key] = u
	return map[string]any{"UICustomization": u}, nil
}

// ---- risk configuration ----

type riskInput = map[string]any

func (s *Service) riskKey(in riskInput) (*Pool, string, error) {
	poolID, _ := in["UserPoolId"].(string)
	client, _ := in["ClientId"].(string)
	p, err := s.pool(poolID)
	if err != nil {
		return nil, "", err
	}
	if client != "" && p.Clients[client] == nil {
		return nil, "", s.noClient(client, p.ID)
	}
	return p, cmp.Or(client, "ALL"), nil
}

func (s *Service) setRiskConfiguration(c *core.Ctx, in *riskInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, key, err := s.riskKey(*in)
	if err != nil {
		return nil, err
	}
	if p.Risk == nil {
		p.Risk = map[string]map[string]any{}
	}
	p.Risk[key] = *in
	return map[string]any{"RiskConfiguration": *in}, nil
}

func (s *Service) describeRiskConfiguration(c *core.Ctx, in *riskInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, key, err := s.riskKey(*in)
	if err != nil {
		return nil, err
	}
	if r := p.Risk[key]; r != nil {
		return map[string]any{"RiskConfiguration": r}, nil
	}
	return map[string]any{}, nil
}

// ---- log delivery ----

type logInput struct {
	UserPoolId        string
	LogConfigurations []map[string]any
}

func (s *Service) getLogDeliveryConfiguration(c *core.Ctx, in *logInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	return map[string]any{"LogDeliveryConfiguration": map[string]any{"UserPoolId": p.ID, "LogConfigurations": orList(p.LogConfigs)}}, nil
}

func orList[V any](l []V) []V {
	if l == nil {
		return []V{}
	}
	return l
}

func (s *Service) setLogDeliveryConfiguration(c *core.Ctx, in *logInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.st.Pools[in.UserPoolId]
	if !ok {
		return nil, core.Errorf(400, "ResourceNotFoundException", "UserPool with ID: %sdoes not exist.", in.UserPoolId)
	}
	for _, l := range in.LogConfigurations {
		s3, _ := l["S3Configuration"].(map[string]any)
		if arn, _ := s3["BucketArn"].(string); arn != "" && (!strings.HasPrefix(arn, "arn:aws:s3:::") || len(arn) > len("arn:aws:s3:::")+63) { // an S3 bucket name has at most 63 characters
			return nil, invalid("Invalid ARN, please check the arn : %s", arn)
		}
		if p.Settings.UserPoolTier == "ESSENTIALS" || p.Settings.UserPoolTier == "LITE" {
			if src, _ := l["EventSource"].(string); src == "userAuthEvents" {
				return nil, core.Errorf(400, "FeatureUnavailableInTierException", "The following feature is not available for the %s pricing tier configured: Log Streaming", p.Settings.UserPoolTier)
			}
		}
	}
	p.LogConfigs = in.LogConfigurations
	return map[string]any{"LogDeliveryConfiguration": map[string]any{"UserPoolId": p.ID, "LogConfigurations": orList(p.LogConfigs)}}, nil
}

// ---- replicas and provisioned limits ----

func (s *Service) listUserPoolReplicas(c *core.Ctx, in *poolInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	return map[string]any{"UserPoolReplicas": []map[string]any{{"RegionName": p.Region, "Role": "PRIMARY", "Status": "ACTIVE", "UserPoolArn": p.arn()}}}, nil
}

type replicaInput struct{ UserPoolId, RegionName, Status string }

// createUserPoolReplica is refused: pogi runs one region, so a replica has nowhere to live.
func (s *Service) createUserPoolReplica(c *core.Ctx, in *replicaInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.st.Pools[in.UserPoolId]
	if !ok {
		return nil, core.Errorf(400, "ResourceNotFoundException", "UserPool with ID: %sdoes not exist.", in.UserPoolId)
	}
	if in.RegionName == p.Region {
		return nil, invalid("Replica must be created in a different region")
	}
	return nil, invalid("Replicas in other regions are not supported by pogi")
}

func (s *Service) noReplica(in *replicaInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.st.Pools[in.UserPoolId]; !ok {
		return nil, core.Errorf(400, "ResourceNotFoundException", "UserPool with ID: %sdoes not exist.", in.UserPoolId)
	}
	return nil, core.Errorf(400, "ResourceNotFoundException", "Replica not found in the requested region")
}

func (s *Service) updateUserPoolReplica(c *core.Ctx, in *replicaInput) (any, error) {
	return s.noReplica(in)
}
func (s *Service) deleteUserPoolReplica(c *core.Ctx, in *replicaInput) (any, error) {
	return s.noReplica(in)
}

type limitInput struct {
	LimitDefinition struct {
		LimitClass string
		Attributes map[string]string
	}
	RequestedLimitValue int
}

// limitCeilings are the request rate AWS gives an account for each API category.
var limitCeilings = map[string]int{"UserAuthentication": 120, "UserRead": 120, "UserCreation": 50}

// limit checks a limit definition and returns its category, its ceiling and its current value. Lock held.
func (s *Service) limit(in *limitInput) (string, int, int, error) {
	if in.LimitDefinition.LimitClass != "API_CATEGORY" {
		return "", 0, 0, invalid("Unknown limit class: %s", in.LimitDefinition.LimitClass)
	}
	cat := in.LimitDefinition.Attributes["Category"]
	ceil, ok := limitCeilings[cat]
	if !ok {
		return "", 0, 0, invalid("Unknown API_CATEGORY category: %s", cat)
	}
	return cat, ceil, cmp.Or(s.st.Limits[cat], ceil), nil
}

func (s *Service) limitView(in *limitInput, free, now int) map[string]any {
	return map[string]any{"Limit": map[string]any{"LimitDefinition": in.LimitDefinition, "FreeLimitValue": free, "ProvisionedLimitValue": now}}
}

func (s *Service) getProvisionedLimit(c *core.Ctx, in *limitInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, free, now, err := s.limit(in)
	if err != nil {
		return nil, err
	}
	return s.limitView(in, free, now), nil
}

func (s *Service) updateProvisionedLimit(c *core.Ctx, in *limitInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cat, free, now, err := s.limit(in)
	if err != nil {
		return nil, err
	}
	_, set := s.st.Limits[cat]
	switch v := in.RequestedLimitValue; {
	case v > free:
		return nil, core.Errorf(400, "ServiceQuotaExceededException", "Requested value %d exceeds Service Quota ceiling of %d", v, free)
	case v == now && set: // the first request counts as a change, whatever it asks
		return nil, invalid("Requested value is the same as the current provisioned limit")
	default:
		if s.st.Limits == nil {
			s.st.Limits = map[string]int{}
		}
		s.st.Limits[cat] = v
		return s.limitView(in, free, v), nil
	}
}
