package web

// The IAM center's writes: create and delete identities and their keys, and attach and detach access. Each goes
// through the cloud's own API in process, as the CLIs do, so the state is the same. The cloud's error is what
// the page shows. A new key or secret is never put in a URL: the page that answers the POST carries it.

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/azure/arm"
	"github.com/nrndev/pogi/internal/core"
	giam "github.com/nrndev/pogi/internal/gcp/iam"
	"google.golang.org/grpc/status"
)

func (ui *UI) iamHeadOf(r *http.Request, cloud, tab string) iamHead {
	r.URL.RawQuery = url.Values{"c": {cloud}, "tab": {tab}}.Encode()
	return ui.iamHeadFor(r)
}

// iamTo is a tab of the center, for a redirect.
func iamTo(cloud, tab string, more ...string) string {
	v := url.Values{"c": {cloud}, "tab": {tab}}
	for i := 0; i+1 < len(more); i += 2 {
		if more[i+1] != "" {
			v.Set(more[i], more[i+1])
		}
	}
	return "/_pogi/iam?" + v.Encode()
}

func formOf(r *http.Request, name string) string { return strings.TrimSpace(r.FormValue(name)) }

// ---- identities ----

func (ui *UI) iamIdentityPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	cloud := formOf(r, "c")
	if !slices.Contains([]string{core.AWS, core.GCP, core.Azure}, cloud) {
		done(w, r, iamTo(core.AWS, "identities"), "", errors.New("c must be aws, gcp or azure"))
		return
	}
	head := ui.iamHeadOf(r, cloud, "identities")
	cloud = head.View // the console's cloud picker wins, as it does for the page
	target := ui.iamTarget(r, cloud)
	var msg string
	var sec *iamSecret
	var err error
	switch cloud {
	case core.AWS:
		msg, sec, err = ui.awsIdentity(r, target)
	case core.GCP:
		msg, sec, err = ui.gcpIdentity(r, target)
	default:
		msg, sec, err = ui.azureIdentity(r)
	}
	to := iamTo(cloud, "identities", "identity", formOf(r, "keep"))
	if err != nil || sec == nil {
		done(w, r, to, msg, err)
		return
	}
	if r.Header.Get("HX-Request") != "" {
		w.Header().Set("HX-Replace-Url", to) // a reload then shows the tab without the secret
	}
	ui.iamCenter(w, r, head, sec)
}

// awsIdentity runs one identity form of AWS.
func (ui *UI) awsIdentity(r *http.Request, acct string) (string, *iamSecret, error) {
	f := url.Values{}
	switch op := formOf(r, "op"); op {
	case "create-user", "create-group":
		kind := strings.TrimPrefix(op, "create-")
		name := formOf(r, "name")
		f.Set(strings.ToUpper(kind[:1])+kind[1:]+"Name", name)
		f.Set("Action", "Create"+strings.ToUpper(kind[:1])+kind[1:])
		_, err := ui.awsIAM(acct, f)
		return "Created " + kind + " " + name, nil, err
	case "create-role":
		name, trust := formOf(r, "name"), r.FormValue("trust")
		f.Set("Action", "CreateRole")
		f.Set("RoleName", name)
		f.Set("AssumeRolePolicyDocument", trust)
		_, err := ui.awsIAM(acct, f)
		return "Created role " + name, nil, err
	case "create-key":
		_, name := awsNameOf(formOf(r, "id"))
		f.Set("Action", "CreateAccessKey")
		f.Set("UserName", name)
		b, err := ui.awsIAM(acct, f)
		if err != nil {
			return "", nil, err
		}
		var x struct {
			ID     string `xml:"CreateAccessKeyResult>AccessKey>AccessKeyId"`
			Secret string `xml:"CreateAccessKeyResult>AccessKey>SecretAccessKey"`
		}
		if err := xml.Unmarshal(b, &x); err != nil {
			return "", nil, fmt.Errorf("the answer to CreateAccessKey could not be read: %w", err)
		}
		return "", &iamSecret{Title: "Access key for " + name, Note: "This is the only time the secret is shown. Copy it now.",
			Lines: []iamLine{{"Access key ID", x.ID}, {"Secret access key", x.Secret}}}, nil
	case "delete":
		kind, name := awsNameOf(formOf(r, "id"))
		act := map[string]string{"user": "DeleteUser", "role": "DeleteRole", "group": "DeleteGroup"}[kind]
		if act == "" {
			return "", nil, fmt.Errorf("%q is not the ARN of a user, role or group", formOf(r, "id"))
		}
		f.Set("Action", act)
		f.Set(strings.ToUpper(kind[:1])+kind[1:]+"Name", name)
		_, err := ui.awsIAM(acct, f)
		return "Deleted " + kind + " " + name, nil, err
	case "delete-key":
		_, name := awsNameOf(formOf(r, "id"))
		f.Set("Action", "DeleteAccessKey")
		f.Set("UserName", name)
		f.Set("AccessKeyId", formOf(r, "key"))
		_, err := ui.awsIAM(acct, f)
		return "Deleted access key", nil, err
	default:
		return "", nil, fmt.Errorf("unknown action %q", op)
	}
}

// awsNameOf splits an IAM ARN into its kind (user, role or group) and its name, without the path.
func awsNameOf(arn string) (kind, name string) {
	_, _, _, res, _ := core.ParseARN(arn)
	kind, rest, _ := strings.Cut(res, "/")
	return kind, rest[strings.LastIndex(rest, "/")+1:]
}

// awsIAM sends a Query-protocol call to pogi's IAM as the console, in the account, and returns the XML answer.
func (ui *UI) awsIAM(acct string, f url.Values) ([]byte, error) {
	f.Set("Version", "2010-05-08")
	if a := f.Get("Action"); !strings.HasPrefix(a, "List") && !strings.HasPrefix(a, "Get") {
		if err := ui.hub.ClosedError(core.AWS, "iam", acct, http.MethodPost, "/"); err != nil {
			return nil, err
		}
	}
	req, _ := http.NewRequest(http.MethodPost, "http://localhost/", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set(core.ConsoleHeader, "1")
	status, resp := ui.hub.DoServiceAs("iam", acct, ui.hub.Cfg.Region, req)
	if status >= 300 {
		var e struct {
			Code    string `xml:"Error>Code"`
			Message string `xml:"Error>Message"`
		}
		if xml.Unmarshal(resp, &e) == nil && e.Code != "" {
			return nil, fmt.Errorf("%s: %s", e.Code, e.Message)
		}
		return nil, fmt.Errorf("IAM answered %d", status)
	}
	return resp, nil
}

// gcpIdentity runs one identity form of Google Cloud. Users have no project: the directory is pogi's own.
func (ui *UI) gcpIdentity(r *http.Request, project string) (string, *iamSecret, error) {
	sa := func(email string) string {
		return "/v1/projects/" + url.PathEscape(project) + "/serviceAccounts/" + url.PathEscape(email)
	}
	dir, _ := ui.hub.Service("gcpiam").(*giam.Service)
	if dir == nil {
		return "", nil, errors.New("the gcpiam service is not enabled")
	}
	switch op := formOf(r, "op"); op {
	case "create-user":
		err := dir.CreateUser(formOf(r, "email"))
		return "Created user " + strings.ToLower(formOf(r, "email")), nil, grpcMessage(err)
	case "create-sa":
		in := map[string]any{"accountId": formOf(r, "name"), "serviceAccount": map[string]string{"displayName": formOf(r, "display")}}
		err := ui.gcpRest("POST", "/v1/projects/"+url.PathEscape(project)+"/serviceAccounts", in, nil)
		return "Created service account " + formOf(r, "name"), nil, err
	case "create-key":
		email := strings.TrimPrefix(formOf(r, "id"), "serviceAccount:")
		var out struct{ PrivateKeyData string }
		if err := ui.gcpRest("POST", sa(email)+"/keys", map[string]any{}, &out); err != nil {
			return "", nil, err
		}
		file, err := base64.StdEncoding.DecodeString(out.PrivateKeyData)
		if err != nil {
			return "", nil, fmt.Errorf("the key could not be read: %w", err)
		}
		return "", &iamSecret{Title: "Key for " + email, Note: "This is the only time the key file is shown. Copy it now and save it as a .json file.",
			Lines: []iamLine{{"Key file", string(file)}}}, nil
	case "delete":
		id := formOf(r, "id")
		if email, ok := strings.CutPrefix(id, "user:"); ok {
			return "Deleted user " + email, nil, grpcMessage(dir.DeleteUser(email))
		}
		email := strings.TrimPrefix(id, "serviceAccount:")
		return "Deleted service account " + email, nil, ui.gcpRest("DELETE", sa(email), nil, nil)
	case "delete-key":
		name := formOf(r, "key")
		if !strings.HasPrefix(name, "projects/"+project+"/serviceAccounts/") || !strings.Contains(name, "/keys/") {
			return "", nil, fmt.Errorf("%q is not a key of a service account in project %s", name, project)
		}
		return "Deleted key", nil, ui.gcpRest("DELETE", "/v1/"+name, nil, nil)
	default:
		return "", nil, fmt.Errorf("unknown action %q", op)
	}
}

func grpcMessage(err error) error {
	if err == nil {
		return nil
	}
	if s, ok := status.FromError(err); ok {
		return errors.New(s.Message())
	}
	return err
}

// gcpRest sends a JSON call to Google's IAM (or Resource Manager) in process, as the console.
func (ui *UI) gcpRest(method, path string, body, out any) error {
	return ui.restCall("gcpiam", method, path, body, out, gcpError)
}

func (ui *UI) restCall(svc, method, path string, body, out any, fail func(int, []byte) error) error {
	var rd io.Reader = http.NoBody
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	if method != http.MethodGet {
		if err := ui.hub.ClosedError(core.GCP, svc, "", method, path); err != nil {
			return err
		}
	}
	req, _ := http.NewRequest(method, "http://localhost"+path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(core.ConsoleHeader, "1")
	code, resp := ui.hub.DoService(svc, req)
	if code >= 300 {
		return fail(code, resp)
	}
	if out != nil && len(resp) > 0 {
		return json.Unmarshal(resp, out)
	}
	return nil
}

// azureIdentity runs one identity form of Azure: Microsoft Graph objects, which belong to the tenant.
func (ui *UI) azureIdentity(r *http.Request) (string, *iamSecret, error) {
	switch op := formOf(r, "op"); op {
	case "create-user":
		upn := formOf(r, "upn")
		in := map[string]any{"accountEnabled": true, "userPrincipalName": upn, "displayName": cmp.Or(formOf(r, "display"), upn), "mailNickname": strings.Split(upn, "@")[0]}
		return "Created user " + upn, nil, ui.graph("POST", "/users", in, nil)
	case "create-group":
		name := formOf(r, "name")
		in := map[string]any{"displayName": name, "mailNickname": name, "securityEnabled": true, "mailEnabled": false, "groupTypes": []string{}}
		return "Created group " + name, nil, ui.graph("POST", "/groups", in, nil)
	case "create-sp":
		return ui.azureNewSP(formOf(r, "name"))
	case "delete":
		return ui.azureDelete(formOf(r, "id"))
	case "add-member":
		in := map[string]string{"@odata.id": "http://localhost/v1.0/directoryObjects/" + url.PathEscape(formOf(r, "member"))}
		return "Added to the group", nil, ui.graph("POST", "/groups/"+url.PathEscape(formOf(r, "id"))+"/members/$ref", in, nil)
	case "remove-member":
		return "Removed from the group", nil, ui.graph("DELETE", "/groups/"+url.PathEscape(formOf(r, "id"))+"/members/"+url.PathEscape(formOf(r, "member"))+"/$ref", nil, nil)
	default:
		return "", nil, fmt.Errorf("unknown action %q", op)
	}
}

// azureNewSP makes an app registration, its service principal and a client secret, as the portal does. A
// step that fails takes the app back out.
func (ui *UI) azureNewSP(name string) (string, *iamSecret, error) {
	var app struct{ ID, AppID string }
	if err := ui.graph("POST", "/applications", map[string]any{"displayName": name}, &app); err != nil {
		return "", nil, err
	}
	var pw struct{ SecretText string }
	err := ui.graph("POST", "/servicePrincipals", map[string]any{"appId": app.AppID}, nil)
	if err == nil {
		err = ui.graph("POST", "/applications/"+app.ID+"/addPassword", map[string]any{"passwordCredential": map[string]string{"displayName": "pogi console"}}, &pw)
	}
	if err != nil {
		ui.graph("DELETE", "/applications/"+app.ID, nil, nil)
		return "", nil, err
	}
	return "", &iamSecret{Title: "Service principal " + name, Note: "This is the only time the client secret is shown. Copy it now.",
		Lines: []iamLine{{"Client ID", app.AppID}, {"Tenant ID", arm.TenantID}, {"Client secret", pw.SecretText}}}, nil
}

// azureObject reads a directory object by ID: its collection (users, groups or servicePrincipals) and app ID.
func (ui *UI) azureObject(id string) (coll, appID string, err error) {
	var obj struct {
		Context string `json:"@odata.context"`
		AppID   string `json:"appId"`
	}
	if err := ui.graph("GET", "/directoryObjects/"+url.PathEscape(id), nil, &obj); err != nil {
		return "", "", err
	}
	for _, c := range []string{"users", "groups", "servicePrincipals"} {
		if strings.Contains(obj.Context, "#"+c+"/") {
			return c, obj.AppID, nil
		}
	}
	return "", "", fmt.Errorf("%s is not a user, group or service principal", id)
}

// azureDelete deletes a user, group or service principal by object ID (and a service principal's app).
func (ui *UI) azureDelete(id string) (string, *iamSecret, error) {
	coll, appID, err := ui.azureObject(id)
	if err != nil {
		return "", nil, err
	}
	if err := ui.graph("DELETE", "/"+coll+"/"+url.PathEscape(id), nil, nil); err != nil {
		return "", nil, err
	}
	if coll == "servicePrincipals" && appID != "" { // its app registration, if it has one
		ui.graph("DELETE", "/applications(appId='"+url.PathEscape(appID)+"')", nil, nil)
	}
	return "Deleted", nil, nil
}

// graph sends a call to pogi's Microsoft Graph in process, as the console.
func (ui *UI) graph(method, path string, body, out any) error {
	var rd io.Reader = http.NoBody
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://localhost/v1.0"+path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer pogi-console")
	req.Header.Set(core.ConsoleHeader, "1")
	code, resp := ui.hub.DoService("graph", req)
	if code >= 300 {
		var e struct {
			Error struct{ Code, Message string }
		}
		if json.Unmarshal(resp, &e) == nil && e.Error.Message != "" {
			return fmt.Errorf("%s: %s", e.Error.Code, e.Error.Message)
		}
		return fmt.Errorf("Microsoft Graph answered %d", code)
	}
	if out != nil && len(resp) > 0 {
		return json.Unmarshal(resp, out)
	}
	return nil
}

// iamIdentityDetail fills the keys of the picked identity, or the members of a picked Azure group.
func (ui *UI) iamIdentityDetail(r *http.Request, d *iamCenterData) {
	if d.View == core.AWS {
		d.TrustDoc = fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::%s:root"},"Action":"sts:AssumeRole"}]}`, d.Target)
	}
	p := d.Picked
	if p == nil {
		return
	}
	switch {
	case d.View == core.AWS && p.Kind == "user":
		var x struct {
			Keys []struct{ AccessKeyId, Status, CreateDate string } `xml:"ListAccessKeysResult>AccessKeyMetadata>member"`
		}
		b, err := ui.awsIAM(d.Target, urlValues("Action", "ListAccessKeys", "UserName", p.Name))
		if err == nil {
			err = xml.Unmarshal(b, &x)
		}
		if err != nil {
			d.Hint = err.Error()
		}
		for _, k := range x.Keys {
			d.Keys = append(d.Keys, iamKey{ID: k.AccessKeyId, Label: k.AccessKeyId, Status: k.Status, When: iamWhen(k.CreateDate),
				Vals: jsonVals(map[string]string{"c": d.View, "op": "delete-key", "id": p.ID, "key": k.AccessKeyId, "keep": p.ID}), Confirm: "Delete access key " + k.AccessKeyId + "? Calls that use it fail from now on."})
		}
	case d.View == core.GCP && p.Kind == "serviceAccount":
		var out struct {
			Keys []struct{ Name, KeyType, ValidAfterTime string }
		}
		email := strings.TrimPrefix(p.ID, "serviceAccount:")
		if err := ui.gcpRest("GET", "/v1/projects/"+url.PathEscape(d.Target)+"/serviceAccounts/"+url.PathEscape(email)+"/keys", nil, &out); err != nil {
			d.Hint = err.Error()
		}
		for _, k := range out.Keys {
			id := k.Name[strings.LastIndex(k.Name, "/")+1:]
			d.Keys = append(d.Keys, iamKey{ID: id, Label: id, Status: strings.ToLower(strings.TrimPrefix(k.KeyType, "USER_")), When: iamWhen(k.ValidAfterTime),
				Vals: jsonVals(map[string]string{"c": d.View, "op": "delete-key", "id": p.ID, "key": k.Name, "keep": p.ID}), Confirm: "Delete key " + id + "? Calls that use it fail from now on."})
		}
	case d.View == core.Azure && p.Kind == "group":
		var out struct {
			Value []struct{ ID, DisplayName, UserPrincipalName string }
		}
		if err := ui.graph("GET", "/groups/"+url.PathEscape(p.ID)+"/members", nil, &out); err != nil {
			d.Hint = err.Error()
		}
		in := map[string]bool{}
		for _, m := range out.Value {
			in[m.ID] = true
			d.Members = append(d.Members, iamKey{ID: m.ID, Label: cmp.Or(m.UserPrincipalName, m.DisplayName), Status: m.ID,
				Vals: jsonVals(map[string]string{"c": d.View, "op": "remove-member", "id": p.ID, "member": m.ID, "keep": p.ID}), Confirm: "Remove " + cmp.Or(m.UserPrincipalName, m.DisplayName) + " from " + p.Name + "?"})
		}
		for _, i := range d.Idents {
			if i.Kind != "group" && !in[i.ID] && i.Kind != "managedIdentity" && !i.FirstParty {
				d.Candidates = append(d.Candidates, i)
			}
		}
	}
}

func urlValues(kv ...string) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

// ---- access ----

// iamRoleChoices are the names the attach form's box suggests: AWS managed policies, Azure roles. Google's
// roles are too many to list: the box takes any role, and the attach checks that it exists.
func (ui *UI) iamRoleChoices(cloud, target string) []string {
	var out []string
	switch cloud {
	case core.AWS:
		b, err := ui.awsIAM(target, urlValues("Action", "ListPolicies", "Scope", "All", "OnlyAttached", "false", "MaxItems", "200"))
		var x struct {
			Arns []string `xml:"ListPoliciesResult>Policies>member>Arn"`
		}
		if err == nil && xml.Unmarshal(b, &x) == nil {
			out = x.Arns
		}
	case core.Azure:
		roles, _ := ui.azureRoles(target)
		for n := range roles {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// azureRoles maps role names to role definition IDs in the subscription.
func (ui *UI) azureRoles(sub string) (map[string]string, error) {
	code, resp := ui.armDo(http.MethodGet, "/subscriptions/"+sub+"/providers/Microsoft.Authorization/roleDefinitions", nil)
	if code >= 300 {
		return nil, armError(code, resp)
	}
	var x struct {
		Value []struct {
			ID         string
			Properties struct{ RoleName string }
		}
	}
	if err := json.Unmarshal(resp, &x); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, v := range x.Value {
		out[v.Properties.RoleName] = v.ID
	}
	return out, nil
}

func (ui *UI) iamGrantPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	cloud := formOf(r, "c")
	if !slices.Contains([]string{core.AWS, core.GCP, core.Azure}, cloud) {
		done(w, r, iamTo(core.AWS, "access"), "", errors.New("c must be aws, gcp or azure"))
		return
	}
	cloud = ui.iamHeadOf(r, cloud, "access").View
	target, id, op := ui.iamTarget(r, cloud), formOf(r, "id"), formOf(r, "op")
	var msg string
	var err error
	switch cloud {
	case core.AWS:
		msg, err = ui.awsGrant(r, target, id, op)
	case core.GCP:
		msg, err = ui.gcpGrant(r, target, id, op)
	default:
		msg, err = ui.azureGrant(r, target, id, op)
	}
	done(w, r, iamTo(cloud, "access", "identity", id), msg, err)
}

func (ui *UI) awsGrant(r *http.Request, acct, id, op string) (string, error) {
	kind, name := awsNameOf(id)
	if kind != "user" && kind != "role" && kind != "group" {
		return "", fmt.Errorf("%q is not the ARN of a user, role or group", id)
	}
	arn := formOf(r, "arn")
	if op == "attach" {
		arn = formOf(r, "role")
	}
	if arn == "" {
		return "", errors.New("a policy ARN is needed, such as arn:aws:iam::aws:policy/ReadOnlyAccess")
	}
	k := strings.ToUpper(kind[:1]) + kind[1:]
	f := urlValues("Action", map[string]string{"attach": "Attach", "detach": "Detach"}[op]+k+"Policy", k+"Name", name, "PolicyArn", arn)
	if op != "attach" && op != "detach" {
		return "", fmt.Errorf("unknown action %q", op)
	}
	_, err := ui.awsIAM(acct, f)
	return map[string]string{"attach": "Attached ", "detach": "Detached "}[op] + arn[strings.LastIndex(arn, "/")+1:], err
}

// gcpGrant adds a member to a binding of the project's policy, or takes it out. A binding that names a role
// that does not exist is refused.
func (ui *UI) gcpGrant(r *http.Request, project, member, op string) (string, error) {
	if !strings.Contains(member, ":") {
		return "", fmt.Errorf("%q is not a member such as user:alice@example.com", member)
	}
	role, cond := formOf(r, "role"), formOf(r, "condition")
	if role == "" {
		return "", errors.New("a role is needed, such as roles/pubsub.publisher")
	}
	res := "/v1/projects/" + url.PathEscape(project)
	if op == "attach" {
		if err := ui.gcpRest("GET", "/v1/"+role, nil, nil); err != nil {
			return "", fmt.Errorf("role %s: %w", role, err)
		}
	}
	var pol map[string]any
	if err := ui.restCall("resourcemanager", "POST", res+":getIamPolicy", map[string]any{}, &pol, gcpError); err != nil {
		return "", err
	}
	bindings, _ := pol["bindings"].([]any)
	same := func(b map[string]any) bool {
		c, _ := b["condition"].(map[string]any)
		expr, _ := c["expression"].(string)
		return b["role"] == role && expr == cond
	}
	found := false
	out := []any{} // never null: the API refuses a null list
	for _, x := range bindings {
		b, _ := x.(map[string]any)
		if b != nil && same(b) {
			found = true
			ms, _ := b["members"].([]any)
			if op == "attach" && !slices.Contains(ms, any(member)) {
				ms = append(ms, member)
			}
			if op == "detach" {
				ms = slices.DeleteFunc(ms, func(m any) bool { return m == member })
			}
			if len(ms) == 0 {
				continue
			}
			b["members"] = ms
		}
		out = append(out, x)
	}
	switch {
	case op == "attach" && !found:
		b := map[string]any{"role": role, "members": []any{member}}
		if cond != "" {
			b["condition"] = map[string]string{"title": "pogi console", "expression": cond}
			pol["version"] = 3
		}
		out = append(out, b)
	case op == "detach" && !found:
		return "", fmt.Errorf("%s has no binding of %s there", member, role)
	case op != "attach" && op != "detach":
		return "", fmt.Errorf("unknown action %q", op)
	}
	pol["bindings"] = out
	if err := ui.restCall("resourcemanager", "POST", res+":setIamPolicy", map[string]any{"policy": pol}, nil, gcpError); err != nil {
		return "", err
	}
	return map[string]string{"attach": "Bound ", "detach": "Removed "}[op] + role, nil
}

// azureGrant assigns a role to an identity at a scope, or deletes an assignment.
func (ui *UI) azureGrant(r *http.Request, sub, oid, op string) (string, error) {
	switch op {
	case "detach":
		asg := formOf(r, "arn")
		if !strings.Contains(strings.ToLower(asg), "/providers/microsoft.authorization/roleassignments/") {
			return "", fmt.Errorf("%q is not a role assignment", asg)
		}
		if err := ui.hub.ClosedError(core.Azure, "arm", "", http.MethodDelete, asg); err != nil {
			return "", err
		}
		code, resp := ui.armDo(http.MethodDelete, asg, nil)
		if code >= 300 {
			return "", armError(code, resp)
		}
		return "Removed the assignment", nil
	case "attach":
		role, scope := formOf(r, "role"), strings.TrimRight(cmp.Or(formOf(r, "scope"), "/subscriptions/"+sub), "/")
		if !strings.EqualFold(scope, "/subscriptions/"+sub) && !strings.HasPrefix(strings.ToLower(scope), strings.ToLower("/subscriptions/"+sub+"/")) {
			return "", fmt.Errorf("scope: give a scope in subscription %s, such as /subscriptions/%s/resourceGroups/NAME", sub, sub)
		}
		roles, err := ui.azureRoles(sub)
		if err != nil {
			return "", err
		}
		var def string
		for n, id := range roles {
			if strings.EqualFold(n, role) {
				def = id
			}
		}
		if def == "" {
			return "", fmt.Errorf("role: no role named %q (the box suggests the roles of subscription %s)", role, sub)
		}
		coll, _, err := ui.azureObject(oid)
		if err != nil {
			return "", err
		}
		typ := map[string]string{"users": "User", "groups": "Group", "servicePrincipals": "ServicePrincipal"}[coll]
		body, _ := json.Marshal(map[string]any{"properties": map[string]any{"roleDefinitionId": def, "principalId": oid, "principalType": typ, "scope": scope}})
		path := scope + "/providers/Microsoft.Authorization/roleAssignments/" + core.UUID()
		if err := ui.hub.ClosedError(core.Azure, "arm", "", http.MethodPut, path); err != nil {
			return "", err
		}
		code, resp := ui.armDo(http.MethodPut, path, body)
		if code >= 300 {
			return "", armError(code, resp)
		}
		return "Assigned " + role, nil
	}
	return "", fmt.Errorf("unknown action %q", op)
}
