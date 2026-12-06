package seed

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/config"
	"github.com/nrndev/pogi/internal/core"
)

// accounts makes the AWS accounts, Google projects and Azure subscriptions of pogi.yaml, in each cloud's own
// way, and sets their IAM modes. One that exists is left as it is; its IAM mode is set again, because the file
// is where the mode is decided. The cloud's service must be on.
func accounts(h *core.Hub, file string, a config.Accounts) error {
	one := func(at, cloud string, e config.Account, id string) error {
		name := cmp.Or(e.Name, id)
		if row, ok := findAccount(h, cloud, id); !ok || !row.Created {
			if _, err := h.CreateAccount(cloud, core.NewAccount{Name: name, ID: id}); err != nil {
				return fmt.Errorf("%s: %s: %w", file, at, err)
			}
		}
		if e.IAM != "" {
			if err := h.SetAccountIAM(cloud, id, e.IAM); err != nil {
				return fmt.Errorf("%s: %s: %w", file, at, err)
			}
		}
		return nil
	}
	for _, e := range a.AWS {
		if err := one("accounts.aws "+e.ID, core.AWS, e, e.ID); err != nil {
			return err
		}
	}
	for _, e := range a.GCP {
		if err := one("accounts.gcp "+e.ID, core.GCP, e, e.ID); err != nil {
			return err
		}
	}
	for _, e := range a.Azure {
		id := strings.ToLower(cmp.Or(e.ID, config.StableGUID("subscription", e.Name)))
		if err := one("accounts.azure "+e.Name, core.Azure, e, id); err != nil {
			return err
		}
	}
	return nil
}

func findAccount(h *core.Hub, cloud, id string) (core.Account, bool) {
	list := h.Accounts(cloud)
	i := slices.IndexFunc(list, func(a core.Account) bool { return a.ID == id })
	if i < 0 {
		return core.Account{}, false
	}
	return list[i], true
}

// googleIdentities makes the service accounts, each in its project.
func googleIdentities(h *core.Hub, file string, ids config.GCPIdentities) error {
	if len(ids.ServiceAccounts)+len(ids.Users) == 0 {
		return nil
	}
	svc, ok := h.Service("gcpiam").(interface {
		EnsureServiceAccount(project, id string) error
		EnsureUser(email string) error
	})
	if !ok {
		return fmt.Errorf("%s: identities.gcp: the gcpiam service is off", file)
	}
	for _, u := range ids.Users {
		if err := svc.EnsureUser(u); err != nil {
			return fmt.Errorf("%s: identities.gcp.users %s: %w", file, u, err)
		}
	}
	for _, sa := range ids.ServiceAccounts {
		if err := svc.EnsureServiceAccount(cmp.Or(sa.Project, core.DefaultProject), sa.Name); err != nil {
			return fmt.Errorf("%s: identities.gcp.serviceAccounts %s: %w", file, sa.Name, err)
		}
	}
	return nil
}

// azureIdentities makes the service principals with their fixed secrets.
func azureIdentities(h *core.Hub, file string, ids config.AzureIdentities) error {
	if len(ids.ServicePrincipals) == 0 {
		return nil
	}
	svc, ok := h.Service("graph").(interface {
		ImportApp(name, appID, secret string) error
	})
	if !ok {
		return fmt.Errorf("%s: identities.azure.servicePrincipals: the graph service is off", file)
	}
	for _, sp := range ids.ServicePrincipals {
		id := strings.ToLower(cmp.Or(sp.AppID, config.StableGUID("app", sp.Name)))
		if err := svc.ImportApp(sp.Name, id, sp.Secret); err != nil {
			return fmt.Errorf("%s: identities.azure.servicePrincipals %s: %w", file, sp.Name, err)
		}
	}
	return nil
}
