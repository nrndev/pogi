package iam

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The user directory. Google has no IAM API that creates users (they live in Cloud Identity or Workspace),
// so a user is added here: in pogi.yaml `identities.gcp.users`, or by the admin API through CreateUser. A user
// in the directory can sign in with `pogi env --account PROJECT --as alice@example.com`, and an IAM check sees
// the member user:alice@example.com. A token for an email that is not in the directory is still checked as that
// user, as before; the directory only lets `pogi env` make credentials.

// cleanEmail checks a user's email and lower-cases it.
func cleanEmail(email string) (string, error) {
	a, err := mail.ParseAddress(email)
	e := strings.ToLower(strings.TrimSpace(email))
	switch {
	case err != nil || a.Address != strings.TrimSpace(email) || a.Name != "":
		return "", status.Errorf(codes.InvalidArgument, "%q is not an email address such as alice@example.com", email)
	case len(e) > 254:
		return "", status.Errorf(codes.InvalidArgument, "the email is longer than 254 characters")
	case strings.HasSuffix(e, ".gserviceaccount.com"):
		return "", status.Errorf(codes.InvalidArgument, "%s is a service account's email: create a service account in IAM instead", email)
	case e == defaultUser:
		return "", status.Errorf(codes.InvalidArgument, "%s is pogi's default user: it is never checked", email)
	}
	return e, nil
}

// CreateUser adds a user to the directory. A user that is there already is ALREADY_EXISTS.
func (s *Service) CreateUser(email string) error {
	e, err := cleanEmail(email)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.st.Users, e) {
		return status.Errorf(codes.AlreadyExists, "user %s already exists", e)
	}
	s.st.Users = append(s.st.Users, e)
	slices.Sort(s.st.Users)
	return nil
}

// EnsureUser adds a user (pogi.yaml identities); one that exists is left as it is.
func (s *Service) EnsureUser(email string) error {
	if err := s.CreateUser(email); status.Code(err) != codes.AlreadyExists {
		return err
	}
	return nil
}

// DeleteUser removes a user from the directory. Its role bindings stay, as at Google. A missing user is NOT_FOUND.
func (s *Service) DeleteUser(email string) error {
	e := strings.ToLower(strings.TrimSpace(email))
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.Index(s.st.Users, e)
	if i < 0 {
		return status.Errorf(codes.NotFound, "no user %s", email)
	}
	s.st.Users = slices.Delete(s.st.Users, i, i+1)
	return nil
}

// Users are the emails in the directory, sorted.
func (s *Service) Users() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.st.Users)
}

// userCredentials writes an authorized-user file for a user of the directory: gcloud and the Google libraries
// send its refresh token to pogi's token endpoint, which answers with an access token for that user. The file is
// the same every time, so asking twice makes nothing new.
func (s *Service) userCredentials(project, email string) (string, error) {
	e := strings.ToLower(email)
	if !slices.Contains(s.Users(), e) {
		return "", status.Errorf(codes.NotFound, "no user %s in pogi's directory: add it to identities.gcp.users in pogi.yaml, or through the admin API", email)
	}
	if s.hub.Cfg.DataDir == "" {
		return "", core.Errorf(500, "INTERNAL", "pogi has no data dir to write a credentials file to")
	}
	dir, err := filepath.Abs(filepath.Join(s.hub.Cfg.DataDir, "credentials"))
	if err != nil {
		return "", err
	}
	doc, _ := json.Marshal(map[string]string{"type": "authorized_user", "client_id": "pogi.apps.googleusercontent.com", "client_secret": "pogi",
		"refresh_token": "1//pogi-" + base64.RawURLEncoding.EncodeToString([]byte(e)), "token_uri": s.baseURL() + "/token", "quota_project_id": project})
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, project+"-user_"+strings.ReplaceAll(e, "@", "_")+".json")
	return path, os.WriteFile(path, doc, 0o600)
}

// Simulate answers "would member be allowed permission on resource at time at (zero: now)", whatever the mode,
// with the binding that decided. member is user:EMAIL, serviceAccount:EMAIL, allUsers or allAuthenticatedUsers;
// resource is a resource name such as projects/p/topics/t. It uses the same check as a real call.
// A permission pogi does not model, or a resource whose project it cannot tell, is an error: a real call
// there is allowed and not checked.
func (s *Service) Simulate(_ context.Context, member, permission, resource string, at time.Time) (Decision, error) {
	if at.IsZero() {
		at = time.Now()
	}
	if !strings.Contains(member, ":") && member != "allUsers" && member != "allAuthenticatedUsers" {
		return Decision{}, status.Errorf(codes.InvalidArgument, "member %q must be user:EMAIL, serviceAccount:EMAIL, allUsers or allAuthenticatedUsers", member)
	}
	var svc string
	known := callPerms()
	for name, d := range services {
		if strings.HasPrefix(permission, d.prefix+".") && known[permission] {
			svc = name
		}
	}
	if svc == "" {
		return Decision{}, status.Errorf(codes.InvalidArgument, "pogi does not check the permission %q", permission)
	}
	project := projectOf(s.hub, svc, resource)
	if project == "" {
		return Decision{}, status.Errorf(codes.InvalidArgument, "pogi cannot tell the project of %q: name it as projects/PROJECT/...", resource)
	}
	return s.decide(member, svc, permission, scoped(permission, resource), project, at), nil
}
