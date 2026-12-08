package appsync

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Event APIs (the /v2 control plane): an API with an eventConfig and channel
// namespaces. They are kept apart from GraphQL APIs, so an id of one kind is
// not found as the other.
// ponytail: the event data plane (publish and subscribe) is not built.

// EventAPI is an Event API and its channel namespaces.
type EventAPI struct {
	ID           string                       `json:"id"`
	Account      string                       `json:"account"`
	Region       string                       `json:"region"`
	Name         string                       `json:"name"`
	OwnerContact string                       `json:"ownerContact,omitempty"`
	Created      float64                      `json:"created"`
	Tags         map[string]string            `json:"tags,omitempty"`
	Config       map[string]json.RawMessage   `json:"config"`
	Namespaces   map[string]*ChannelNamespace `json:"namespaces"`
	Keys         map[string]*APIKey           `json:"keys,omitempty"`
	Sources      map[string]*DataSource       `json:"sources,omitempty"`
}

// ChannelNamespace is a channel namespace of an Event API.
type ChannelNamespace struct {
	Name           string            `json:"name"`
	Created        float64           `json:"created"`
	LastModified   float64           `json:"lastModified"`
	Tags           map[string]string `json:"tags,omitempty"`
	PublishModes   json.RawMessage   `json:"publishAuthModes,omitempty"`
	SubscribeModes json.RawMessage   `json:"subscribeAuthModes,omitempty"`
	CodeHandlers   string            `json:"codeHandlers,omitempty"`
	HandlerConfigs json.RawMessage   `json:"handlerConfigs,omitempty"`
}

var (
	eventAuthTypes = []string{"AWS_LAMBDA", "AMAZON_COGNITO_USER_POOLS", "OPENID_CONNECT", "AWS_IAM", "API_KEY"}
	nameRE         = regexp.MustCompile(`^[A-Za-z0-9_\- ]+$`)
	nsNameRE       = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,48}[A-Za-z0-9])?$`)
	roleARNRE      = regexp.MustCompile(`^arn:aws(?:-[a-z]+)*:iam::\d{12}:role/.+$`)
	tagCharsRE     = regexp.MustCompile(`^[\p{L}\p{N}\p{Z}_.:/=+\-@]*$`)
)

// validation is AWS's request-validation error: one line per failed rule.
func validation(msgs ...string) error {
	if len(msgs) == 0 {
		return nil
	}
	s := "s"
	if len(msgs) == 1 {
		s = ""
	}
	return core.Errorf(400, "ValidationException", "%d validation error%s detected: %s", len(msgs), s, strings.Join(msgs, "; "))
}

func enumMsg(path string, vals []string) string {
	return fmt.Sprintf("Value at '%s' failed to satisfy constraint: Member must satisfy enum value set: [%s]", path, strings.Join(vals, ", "))
}

// checkName validates an Event API name (1 to 50 characters of [A-Za-z0-9_- ]).
func checkName(name string) []string {
	var m []string
	if n := len([]rune(name)); n < 1 {
		m = append(m, "Value at 'name' failed to satisfy constraint: Member must have length greater than or equal to 1")
	} else if n > 50 {
		m = append(m, "Value at 'name' failed to satisfy constraint: Member must have length less than or equal to 50")
	}
	if !nameRE.MatchString(name) {
		m = append(m, `Value at 'name' failed to satisfy constraint: Member must satisfy regular expression pattern: [A-Za-z0-9_\-\ ]+`)
	}
	return m
}

// authModes lists the authType of every entry of an auth-mode list.
func authModes(raw json.RawMessage) (types []string, enumBad []int) {
	var l []struct {
		AuthType string `json:"authType"`
	}
	json.Unmarshal(raw, &l)
	for i, e := range l {
		types = append(types, e.AuthType)
		if !slices.Contains(eventAuthTypes, e.AuthType) {
			enumBad = append(enumBad, i+1)
		}
	}
	return
}

// checkEventConfig checks an eventConfig as AWS does: enum values first, then
// that each mode list only uses auth types declared in authProviders.
func checkEventConfig(cfg map[string]json.RawMessage) error {
	var m []string
	// AWS reports the lists in this order.
	for _, k := range []string{"defaultPublishAuthModes", "connectionAuthModes", "defaultSubscribeAuthModes", "authProviders"} {
		_, bad := authModes(cfg[k])
		for _, i := range bad {
			m = append(m, enumMsg(fmt.Sprintf("eventConfig.%s.%d.member.authType", k, i), eventAuthTypes))
		}
	}
	if err := validation(m...); err != nil {
		return err
	}
	declared, _ := authModes(cfg["authProviders"])
	for _, k := range []struct{ key, word string }{{"connectionAuthModes", "connect"}, {"defaultPublishAuthModes", "publish"}, {"defaultSubscribeAuthModes", "subscribe"}} {
		used, _ := authModes(cfg[k.key])
		for _, t := range used {
			if !slices.Contains(declared, t) {
				return badRequest("Event API configuration %s auth contains an invalid auth type.", k.word)
			}
		}
	}
	if raw, ok := cfg["logConfig"]; ok {
		var lc struct {
			Role string `json:"cloudWatchLogsRoleArn"`
		}
		json.Unmarshal(raw, &lc)
		if !roleARNRE.MatchString(lc.Role) {
			return badRequest("The cloudWatchLogsRoleArn is invalid. Please refer to the documentation for more details.")
		}
	}
	return nil
}

// checkTags checks the tags of a create call.
func checkTags(tags map[string]string) error {
	if len(tags) > 50 {
		return badRequest("The resultant tag set must not have more than 50 user tags.")
	}
	for _, k := range core.SortedKeys(tags) {
		v := tags[k]
		if n := len([]rune(k)); n < 1 || n > 128 {
			return badRequest("1 validation error detected: Value '%s' at 'addedTags' failed to satisfy constraint: Map keys must satisfy constraint: [Member must have length less than or equal to 128, Member must have length greater than or equal to 1]", mapText(tags))
		}
		if len([]rune(v)) > 256 {
			return badRequest("1 validation error detected: Value '%s' at 'addedTags' failed to satisfy constraint: Map value must satisfy constraint: [Member must have length less than or equal to 256, Member must have length greater than or equal to 0]", mapText(tags))
		}
		if strings.HasPrefix(strings.ToLower(k), "aws:") {
			return badRequest("Invalid tag key. Customers cannot set tag keys starting with aws: (case insensitive)")
		}
		if !tagCharsRE.MatchString(k) || !tagCharsRE.MatchString(v) {
			return badRequest("Tags can only contain letters, numbers, spaces, and the following special characters: _ . : / = + - @")
		}
	}
	return nil
}

// mapText prints a map as Java does: {k=v, k2=v2}.
func mapText(m map[string]string) string {
	var p []string
	for _, k := range core.SortedKeys(m) {
		p = append(p, k+"="+m[k])
	}
	return "{" + strings.Join(p, ", ") + "}"
}

func now() float64 { return float64(time.Now().UnixMilli()) / 1000 }

func (a *EventAPI) arn() string {
	return fmt.Sprintf("arn:aws:appsync:%s:%s:apis/%s", a.Region, a.Account, a.ID)
}

func (n *ChannelNamespace) arn(a *EventAPI) string { return a.arn() + "/channelNamespace/" + n.Name }

func tagsOrEmpty(t map[string]string) map[string]string {
	if t == nil {
		return map[string]string{}
	}
	return t
}

func (a *EventAPI) view(host string) map[string]any {
	out := map[string]any{"apiId": a.ID, "apiArn": a.arn(), "name": a.Name, "created": a.Created, "tags": tagsOrEmpty(a.Tags),
		"dns": dnsNames(host, a.ID, "HTTP"), "eventConfig": a.Config}
	if a.OwnerContact != "" {
		out["ownerContact"] = a.OwnerContact
	}
	return out
}

// eventAPI finds the Event API of the request's apiId; lock held.
func (s *Service) eventAPI(r *http.Request, c *core.Ctx) (*EventAPI, error) {
	if a := s.st.Events[r.PathValue("apiId")]; a != nil && a.Account == c.Account && a.Region == c.Region {
		return a, nil
	}
	return nil, notFound("API not found.")
}

type eventIn struct {
	Name         *string                    `json:"name"`
	OwnerContact string                     `json:"ownerContact"`
	Tags         map[string]string          `json:"tags"`
	EventConfig  map[string]json.RawMessage `json:"eventConfig"`
}

func (in *eventIn) check(create bool) error {
	var m []string
	if in.Name == nil {
		m = append(m, "Value null at 'name' failed to satisfy constraint: Member must not be null")
	} else {
		m = append(m, checkName(*in.Name)...)
	}
	if create && in.Tags != nil && len(in.Tags) == 0 {
		m = append(m, "Value at 'tags' failed to satisfy constraint: Member must have length greater than or equal to 1")
	}
	if err := validation(m...); err != nil {
		return err
	}
	if create {
		if err := checkTags(in.Tags); err != nil {
			return err
		}
	}
	if in.EventConfig != nil {
		return checkEventConfig(in.EventConfig)
	}
	return nil
}

func (s *Service) createEventAPI(r *http.Request, c *core.Ctx) (any, error) {
	var in eventIn
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if err := in.check(true); err != nil {
		return nil, err
	}
	a := &EventAPI{ID: newID(), Account: c.Account, Region: c.Region, Name: *in.Name, OwnerContact: in.OwnerContact, Created: now(),
		Tags: in.Tags, Config: in.EventConfig, Namespaces: map[string]*ChannelNamespace{}}
	if a.Config == nil {
		a.Config = map[string]json.RawMessage{}
	}
	s.st.Events[a.ID] = a
	return map[string]any{"api": a.view(c.Host)}, nil
}

func (s *Service) getEventAPI(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.eventAPI(r, c)
	if err != nil {
		return nil, err
	}
	return map[string]any{"api": a.view(c.Host)}, nil
}

// listPage cuts sorted keys at the request's nextToken and maxResults (0 to
// 25). A token that is not one of the keys is an error.
func listPage(r *http.Request, op string, keys []string) ([]string, string, error) {
	q := r.URL.Query()
	if v := q.Get("maxResults"); v != "" {
		n, err := strconv.Atoi(v)
		switch {
		case err != nil:
			return nil, "", badRequest("Invalid maxResults given.")
		case n > 25:
			return nil, "", validation("Value at 'maxResults' failed to satisfy constraint: Member must have value less than or equal to 25")
		case n < 0:
			return nil, "", validation("Value at 'maxResults' failed to satisfy constraint: Member must have value greater than or equal to 0")
		}
	}
	if t := q.Get("nextToken"); t != "" && !slices.Contains(keys, t) {
		if op == "ListApis" || op == "ListChannelNamespaces" {
			return nil, "", badRequest("Pagination token exception in operation '%s': invalid payload wrapping schema -24949", op)
		}
		return nil, "", badRequest("Invalid pagination token given.")
	}
	keys, next := page(r, keys)
	return keys, next, nil
}

func (s *Service) listEventAPIs(r *http.Request, c *core.Ctx) (any, error) {
	var ids []string
	for id, a := range s.st.Events {
		if a.Account == c.Account && a.Region == c.Region {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	ids, next, err := listPage(r, "ListApis", ids)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, id := range ids {
		a := s.st.Events[id]
		out = append(out, map[string]any{"apiId": a.ID, "apiArn": a.arn(), "name": a.Name, "created": a.Created, "tags": tagsOrEmpty(a.Tags)})
	}
	return listOut("apis", out, next), nil
}

func (s *Service) updateEventAPI(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.eventAPI(r, c)
	if err != nil {
		return nil, err
	}
	var in eventIn
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if err := in.check(false); err != nil {
		return nil, err
	}
	a.Name, a.OwnerContact = *in.Name, in.OwnerContact
	if in.EventConfig != nil {
		a.Config = in.EventConfig
	}
	return map[string]any{"api": a.view(c.Host)}, nil
}

func (s *Service) deleteEventAPI(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.eventAPI(r, c)
	if err != nil {
		return nil, err
	}
	delete(s.st.Events, a.ID)
	return nil, nil
}

// ---- channel namespaces ----

type nsIn struct {
	Name           *string           `json:"name"`
	PublishModes   json.RawMessage   `json:"publishAuthModes"`
	SubscribeModes json.RawMessage   `json:"subscribeAuthModes"`
	CodeHandlers   string            `json:"codeHandlers"`
	HandlerConfigs json.RawMessage   `json:"handlerConfigs"`
	Tags           map[string]string `json:"tags"`
}

func (in *nsIn) check(create bool) error {
	var m []string
	if create {
		switch {
		case in.Name == nil:
			m = append(m, "Value null at 'name' failed to satisfy constraint: Member must not be null")
		case !nsNameRE.MatchString(*in.Name):
			m = append(m, "Value at 'name' failed to satisfy constraint: Member must satisfy regular expression pattern: ([A-Za-z0-9](?:[A-Za-z0-9\\-]{0,48}[A-Za-z0-9])?)")
		}
	}
	for _, k := range []struct {
		key string
		raw json.RawMessage
	}{{"publishAuthModes", in.PublishModes}, {"subscribeAuthModes", in.SubscribeModes}} {
		_, bad := authModes(k.raw)
		for _, i := range bad {
			m = append(m, enumMsg(fmt.Sprintf("%s.%d.member.authType", k.key, i), eventAuthTypes))
		}
	}
	if len([]rune(in.CodeHandlers)) > 32768 {
		m = append(m, "Value at 'codeHandlers' failed to satisfy constraint: Member must have length less than or equal to 32768")
	}
	var hc map[string]struct {
		Behavior    string `json:"behavior"`
		Integration *struct {
			LambdaConfig *struct {
				InvokeType string `json:"invokeType"`
			} `json:"lambdaConfig"`
		} `json:"integration"`
	}
	json.Unmarshal(in.HandlerConfigs, &hc)
	for _, h := range []string{"onPublish", "onSubscribe"} {
		e, ok := hc[h]
		if !ok {
			continue
		}
		if e.Behavior != "" && e.Behavior != "DIRECT" && e.Behavior != "CODE" {
			m = append(m, enumMsg("handlerConfigs."+h+".behavior", []string{"DIRECT", "CODE"}))
		}
		if e.Integration != nil && e.Integration.LambdaConfig != nil {
			if t := e.Integration.LambdaConfig.InvokeType; t != "REQUEST_RESPONSE" && t != "EVENT" {
				m = append(m, enumMsg("handlerConfigs."+h+".integration.lambdaConfig.invokeType", []string{"REQUEST_RESPONSE", "EVENT"}))
			}
		}
	}
	return validation(m...)
}

func nsNotFound(msg string) error { return notFound("%s", msg) }

// view: kind 0 is a list item, 1 the answer to create and update (auth modes
// only if set), 2 the answer to Get (unset auth modes show as []).
func (n *ChannelNamespace) view(a *EventAPI, kind int) map[string]any {
	out := map[string]any{"apiId": a.ID, "channelNamespaceArn": n.arn(a), "name": n.Name, "created": n.Created,
		"lastModified": n.LastModified, "tags": tagsOrEmpty(n.Tags)}
	if kind == 0 {
		return out
	}
	out["handlerConfigs"] = json.RawMessage("{}")
	if len(n.HandlerConfigs) > 0 {
		out["handlerConfigs"] = n.HandlerConfigs
	}
	if n.CodeHandlers != "" {
		out["codeHandlers"] = n.CodeHandlers
	}
	for k, v := range map[string]json.RawMessage{"publishAuthModes": n.PublishModes, "subscribeAuthModes": n.SubscribeModes} {
		if len(v) == 0 && kind == 2 {
			v = json.RawMessage("[]")
		}
		if len(v) > 0 {
			out[k] = v
		}
	}
	return out
}

func (s *Service) createNamespace(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.eventAPI(r, c)
	if err != nil {
		return nil, err
	}
	var in nsIn
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if err := in.check(true); err != nil {
		return nil, err
	}
	if a.Namespaces[*in.Name] != nil {
		return nil, core.Errorf(409, "ConflictException", "Channel namespace already exists.")
	}
	t := now()
	n := &ChannelNamespace{Name: *in.Name, Created: t, LastModified: t, Tags: in.Tags, PublishModes: in.PublishModes,
		SubscribeModes: in.SubscribeModes, CodeHandlers: in.CodeHandlers, HandlerConfigs: in.HandlerConfigs}
	a.Namespaces[n.Name] = n
	return map[string]any{"channelNamespace": n.view(a, 1)}, nil
}

// namespace finds the namespace of the request; msg is what AWS says when it is missing (Get
// answers "Channel namespace not found.", Update and Delete answer an empty message).
func (s *Service) namespace(r *http.Request, c *core.Ctx, msg string) (*EventAPI, *ChannelNamespace, error) {
	a, err := s.eventAPI(r, c)
	if err != nil {
		return nil, nil, err
	}
	n := a.Namespaces[r.PathValue("name")]
	if n == nil {
		return nil, nil, nsNotFound(msg)
	}
	return a, n, nil
}

func (s *Service) getNamespace(r *http.Request, c *core.Ctx) (any, error) {
	a, n, err := s.namespace(r, c, "Channel namespace not found.")
	if err != nil {
		return nil, err
	}
	return map[string]any{"channelNamespace": n.view(a, 2)}, nil
}

func (s *Service) listNamespaces(r *http.Request, c *core.Ctx) (any, error) {
	a, err := s.eventAPI(r, c)
	if err != nil {
		return nil, err
	}
	names, next, err := listPage(r, "ListChannelNamespaces", core.SortedKeys(a.Namespaces))
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, k := range names {
		out = append(out, a.Namespaces[k].view(a, 0))
	}
	return listOut("channelNamespaces", out, next), nil
}

// updateNamespace replaces the settable fields, as AWS does: a field left out is cleared.
func (s *Service) updateNamespace(r *http.Request, c *core.Ctx) (any, error) {
	a, n, err := s.namespace(r, c, "")
	if err != nil {
		return nil, err
	}
	var in nsIn
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if err := in.check(false); err != nil {
		return nil, err
	}
	n.PublishModes, n.SubscribeModes, n.CodeHandlers, n.HandlerConfigs = in.PublishModes, in.SubscribeModes, in.CodeHandlers, in.HandlerConfigs
	n.LastModified = now()
	return map[string]any{"channelNamespace": n.view(a, 1)}, nil
}

func (s *Service) deleteNamespace(r *http.Request, c *core.Ctx) (any, error) {
	a, n, err := s.namespace(r, c, "")
	if err != nil {
		return nil, err
	}
	delete(a.Namespaces, n.Name)
	return nil, nil
}

// ---- tags (GraphQL APIs, Event APIs and channel namespaces) ----

// tagTarget finds the tag map of a resource ARN. set stores a new map.
func (s *Service) tagTarget(arn string) (get func() map[string]string, set func(map[string]string), ok bool) {
	rest, found := strings.CutPrefix(arn, "arn:aws:appsync:")
	parts := strings.Split(rest, ":")
	if !found || len(parts) != 3 || !strings.HasPrefix(parts[2], "apis/") {
		return nil, nil, false // the caller tells a malformed ARN from an unknown one by arnOK
	}
	res := strings.Split(strings.TrimPrefix(parts[2], "apis/"), "/")
	if a := s.st.APIs[res[0]]; a != nil && len(res) == 1 && a.arn("") == arn {
		return func() map[string]string { return a.Tags }, func(t map[string]string) { a.Tags = t }, true
	}
	e := s.st.Events[res[0]]
	if e == nil || e.arn() != "arn:aws:appsync:"+parts[0]+":"+parts[1]+":apis/"+res[0] {
		return nil, nil, false
	}
	switch {
	case len(res) == 1:
		return func() map[string]string { return e.Tags }, func(t map[string]string) { e.Tags = t }, true
	case len(res) == 3 && res[1] == "channelNamespace" && e.Namespaces[res[2]] != nil:
		n := e.Namespaces[res[2]]
		return func() map[string]string { return n.Tags }, func(t map[string]string) { n.Tags = t }, true
	}
	return nil, nil, false
}

func tagKeysOK(tags map[string]string) error {
	for _, k := range core.SortedKeys(tags) {
		if strings.HasPrefix(strings.ToLower(k), "aws:") {
			return badRequest("Invalid tag key. Customers cannot set tag keys starting with aws: (case insensitive)")
		}
	}
	return nil
}

// arnOK reports whether an ARN has the shape of an AppSync resource ARN (apis/...).
func arnOK(arn string) bool {
	rest, found := strings.CutPrefix(arn, "arn:aws:appsync:")
	parts := strings.Split(rest, ":")
	return found && len(parts) == 3 && strings.HasPrefix(parts[2], "apis/")
}
