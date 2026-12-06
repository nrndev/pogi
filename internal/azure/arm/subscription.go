package arm

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Microsoft.Subscription: aliases that make a subscription, and the rename, cancel and enable actions that
// `az account alias`, `az account subscription` and Terraform's azurerm_subscription use. A cancelled
// subscription is Disabled (see core.Hub.Check for what that refuses).

const aliasType = "Microsoft.Subscription/aliases"

func (s *Service) aliases() Provider {
	key := func(id ID) string { return strings.ToLower("/providers/" + aliasType + "/" + id.Name()) }
	doc := func(name string, props map[string]any) map[string]any {
		return map[string]any{"id": "/providers/" + aliasType + "/" + name, "name": name, "type": aliasType, "properties": props}
	}
	return Provider{Type: aliasType, Created: http.StatusCreated,
		Put: func(c *core.Ctx, id ID, body map[string]any) (map[string]any, error) {
			in, _ := clone(body)["properties"].(map[string]any)
			sub, display := strings.ToLower(str(in["subscriptionId"])), str(in["displayName"])
			if sub != "" && !core.IsGUID(sub) {
				return nil, core.Errorf(http.StatusBadRequest, "InvalidSubscriptionId", "The subscription id '%s' is not a valid GUID.", sub)
			}
			if sub == "" && display == "" {
				return nil, core.Errorf(http.StatusBadRequest, "BadRequest", "The displayName is required to create a subscription.")
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if old := s.st.Generic[key(id)]; old != nil { // the same alias again: it keeps its subscription
				if p, _ := old["properties"].(map[string]any); sub == "" || sub == str(p["subscriptionId"]) {
					return old, nil
				}
				return nil, core.Errorf(http.StatusConflict, "AliasAlreadyExists", "The alias '%s' already exists for another subscription.", id.Name())
			}
			if sub == "" {
				sub = core.UUID()
				s.st.Subs[sub] = display
				s.markMade(sub)
			} else if _, ok := s.st.Subs[sub]; !ok { // an alias for a subscription pogi has not met yet
				s.st.Subs[sub] = cmpOr(display, "pogi "+sub[:8])
			}
			props := map[string]any{"subscriptionId": sub, "displayName": s.st.Subs[sub], "provisioningState": "Succeeded"}
			for _, k := range []string{"workload", "billingScope", "resellerId", "managementGroupId"} {
				if v := str(in[k]); v != "" {
					props[k] = v
				}
			}
			d := doc(id.Name(), props)
			s.st.Generic[key(id)] = d
			return d, nil
		},
		Get: func(c *core.Ctx, id ID) (map[string]any, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if d := s.st.Generic[key(id)]; d != nil {
				return d, nil
			}
			return nil, core.Errorf(http.StatusNotFound, "AliasNotFound", "The subscription alias '%s' was not found.", id.Name())
		},
		Delete: func(c *core.Ctx, id ID) error { // the subscription stays: an alias is only a name for it
			s.mu.Lock()
			delete(s.st.Generic, key(id))
			s.mu.Unlock()
			return nil
		},
		List: func(c *core.Ctx, parent ID) ([]map[string]any, error) {
			var out []map[string]any
			out = append(out, s.Generic(aliasType)...) // a copy, as before
			return out, nil
		},
	}
}

// markMade notes that an alias made a subscription; lock held.
func (s *Service) markMade(sub string) {
	if s.st.Made == nil {
		s.st.Made = map[string]bool{}
	}
	s.st.Made[sub] = true
}

// subscriptionAction answers POST /subscriptions/{id}/providers/Microsoft.Subscription/{rename|cancel|enable}.
func (s *Service) subscriptionAction(k *call, sub, action string) (int, any, error) {
	var err error
	switch action {
	case "rename":
		name := str(k.payload()["subscriptionName"])
		if name == "" {
			return 0, nil, core.Errorf(http.StatusBadRequest, "BadRequest", "The subscriptionName is required.")
		}
		err = s.RenameAccount(sub, name)
	case "cancel", "enable":
		err = s.toggle(sub, action == "cancel")
	default:
		err = core.Errorf(http.StatusNotFound, "InvalidRequestUri", "No route registered for '%s'.", k.path())
	}
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, map[string]any{"value": sub}, nil
}

// syncClosed tells the hub which subscriptions are Disabled, so it refuses their writes.
func (s *Service) syncClosed() {
	var ids []string
	s.mu.Lock()
	for id := range s.st.Off {
		ids = append(ids, strings.ToLower(id))
	}
	s.mu.Unlock()
	s.h.SetClosed(core.Azure, ids)
}

// setOff cancels (Disabled) or enables a subscription; lock held.
func (s *Service) setOff(sub string, off bool) {
	if off {
		if s.st.Off == nil {
			s.st.Off = map[string]bool{}
		}
		s.st.Off[sub] = true
	} else {
		delete(s.st.Off, sub)
	}
}

// CreateAccount makes a subscription for the account center, as an alias PUT does: a new GUID unless the
// caller gives one, and an alias named after it.
func (s *Service) CreateAccount(in core.NewAccount) (core.Account, error) {
	sub := strings.ToLower(in.ID)
	if sub == "" {
		sub = core.UUID()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.st.Subs[sub]; ok {
		return core.Account{}, core.Errorf(http.StatusConflict, "SubscriptionAlreadyExists", "The subscription '%s' already exists.", sub)
	}
	alias := strings.Trim(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(in.Name), "-"), "-")
	if alias == "" || s.st.Generic[strings.ToLower("/providers/"+aliasType+"/"+alias)] != nil {
		alias += "-" + sub[:8]
	}
	s.st.Subs[sub] = in.Name
	s.markMade(sub)
	d := map[string]any{"id": "/providers/" + aliasType + "/" + alias, "name": alias, "type": aliasType,
		"properties": map[string]any{"subscriptionId": sub, "displayName": in.Name, "provisioningState": "Succeeded"}}
	s.st.Generic[strings.ToLower(str(d["id"]))] = d
	return core.Account{Cloud: core.Azure, ID: sub, Name: in.Name, Status: "active", Created: true}, nil
}

func (s *Service) known(id string) error {
	if _, ok := s.st.Subs[id]; !ok {
		return core.Errorf(http.StatusNotFound, "SubscriptionNotFound", "The subscription '%s' could not be found.", id)
	}
	return nil
}

// RenameAccount is the rename action.
func (s *Service) RenameAccount(id, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.known(id); err != nil {
		return err
	}
	s.st.Subs[id] = name
	return nil
}

// CloseAccount is the cancel action: the subscription becomes Disabled.
func (s *Service) CloseAccount(id string) error { return s.toggle(id, true) }

// ReopenAccount is the enable action.
func (s *Service) ReopenAccount(id string) error { return s.toggle(id, false) }

func (s *Service) toggle(id string, off bool) error {
	s.mu.Lock()
	err := s.known(id)
	if err == nil {
		s.setOff(id, off)
	}
	s.mu.Unlock()
	s.syncClosed()
	return err
}
