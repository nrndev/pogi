package iam

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"cloud.google.com/go/iam/admin/apiv1/adminpb"
	"github.com/nrndev/pogi/internal/core"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Credentials makes the credentials of a project, or of one service account in it, for pogi's account center.
// as is "" for the project (the variables that name it), sa:EMAIL for a key file of that service account, or a user's email (alice@example.com, or user:alice@example.com) for an authorized-user file of a user in the directory,
// written to the data dir with the variables that point at it and at pogi's token endpoint. The service account must be in this project.
// A key already written for it, and still valid, is used again, so asking twice does not fill the limit of
// ten keys. A new key is logged as a console write in the project.
func (s *Service) Credentials(a core.Account, as string) (core.Credentials, error) {
	gcloud := []string{"CLOUDSDK_CORE_PROJECT=" + a.ID, "GOOGLE_CLOUD_PROJECT=" + a.ID}
	tf := []string{"GOOGLE_PROJECT=" + a.ID, "GOOGLE_CLOUD_PROJECT=" + a.ID}
	var note string
	if as != "" {
		email, isSA := strings.CutPrefix(as, "sa:")
		email, isUser := strings.CutPrefix(email, "user:")
		if email == "" || (!isSA && !isUser && !strings.Contains(email, "@")) {
			return core.Credentials{}, core.Errorf(400, "INVALID_ARGUMENT", "as must be empty (the project), sa:EMAIL or a user's email such as alice@example.com")
		}
		var path string
		var err error
		if isSA || strings.HasSuffix(email, ".gserviceaccount.com") {
			path, err = s.keyFile(a.ID, email)
		} else {
			path, err = s.userCredentials(a.ID, email)
		}
		if err != nil {
			return core.Credentials{}, err
		}
		// gcloud sends the key's JWT to Google's token host unless told otherwise
		gcloud = append(gcloud, "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE="+path, "CLOUDSDK_AUTH_TOKEN_HOST="+s.baseURL()+"/token")
		tf = append(tf, "GOOGLE_APPLICATION_CREDENTIALS="+path)
		note = "gcloud prefers an access token to a credentials file: unset CLOUDSDK_AUTH_ACCESS_TOKEN and CLOUDSDK_AUTH_ACCESS_TOKEN_FILE, which pogi env sets."
	}
	return core.Credentials{Env: map[string][]string{"gcloud": gcloud, "terraform": tf}, Note: note}, nil
}

// keyFile is the path of a credentials file for a service account of the project.
func (s *Service) keyFile(project, email string) (string, error) {
	if s.hub.Cfg.DataDir == "" {
		return "", core.Errorf(500, "INTERNAL", "pogi has no data dir to write a key file to")
	}
	dir, err := filepath.Abs(filepath.Join(s.hub.Cfg.DataDir, "credentials"))
	if err != nil {
		return "", err
	}
	name := "projects/" + project + "/serviceAccounts/" + email
	s.mu.Lock()
	acc, err := s.account(name)
	var keys []string
	if err == nil {
		for _, k := range acc.Keys {
			keys = append(keys, k.ID)
		}
	}
	s.mu.Unlock()
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, project+"-"+strings.ReplaceAll(acc.Email, "@", "_")+".json")
	if b, err := os.ReadFile(path); err == nil {
		var f struct {
			ID string `json:"private_key_id"`
		}
		if json.Unmarshal(b, &f) == nil && slices.Contains(keys, f.ID) {
			return path, nil
		}
	}
	start := time.Now()
	k, err := s.CreateServiceAccountKey(context.Background(), &adminpb.CreateServiceAccountKeyRequest{Name: name})
	s.hub.LogConsole(project, "gcpiam", "CreateServiceAccountKey", name, time.Since(start), err)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, k.PrivateKeyData, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// EnsureServiceAccount makes a service account in a project (pogi.yaml identities); one that exists is left as it is.
func (s *Service) EnsureServiceAccount(project, id string) error {
	_, err := s.CreateServiceAccount(context.Background(), &adminpb.CreateServiceAccountRequest{
		Name: "projects/" + project, AccountId: id, ServiceAccount: &adminpb.ServiceAccount{}})
	if status.Code(err) == codes.AlreadyExists {
		return nil
	}
	return err
}
