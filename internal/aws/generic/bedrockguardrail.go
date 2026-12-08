package generic

import (
	"github.com/nrndev/pogi/internal/aimodel"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Guardrails: the control plane keeps the policies as GetGuardrail shows them and a snapshot per
// published version. Bedrock Runtime checks text against them (words, denied topics, sensitive
// information) in ApplyGuardrail, Converse and the Invoke calls.
//
// ponytail: topics, words and PII are matched with plain text and regular expressions, not a model.

const gdMissing = "This guardrail does not exist."

var gdIDPattern = regexp.MustCompile(`^(([a-z0-9]+)|(arn:aws(-[^:]+)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:guardrail/[a-z0-9]+))$`)

func gdPick(m map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			out[k] = v
		}
	}
	return out
}

// gdList maps each entry of a config list to the members the answer carries.
func gdList(v any, keys ...string) []any {
	out := []any{}
	for _, e := range asList(v) {
		out = append(out, gdPick(aiAmap(e), keys...))
	}
	return out
}

func gdTier(cfg map[string]any) map[string]any {
	name := "CLASSIC"
	if n := str(aiAmap(cfg["tierConfig"])["tierName"]); n != "" {
		name = n
	}
	return map[string]any{"tierName": name}
}

// gdPolicies builds the policy members GetGuardrail answers with from a create or update input.
func gdPolicies(in map[string]any) map[string]any {
	act := []string{"inputAction", "inputEnabled", "outputAction", "outputEnabled"}
	with := func(keys ...string) []string { return append(keys, act...) }
	out := map[string]any{"contentPolicy": nil, "topicPolicy": nil, "wordPolicy": nil, "sensitiveInformationPolicy": nil, "contextualGroundingPolicy": nil}
	if c := aiAmap(in["contentPolicyConfig"]); c != nil {
		out["contentPolicy"] = map[string]any{"tier": gdTier(c), "filters": gdList(c["filtersConfig"],
			with("type", "inputStrength", "outputStrength", "inputModalities", "outputModalities")...)}
	}
	if c := aiAmap(in["topicPolicyConfig"]); c != nil {
		topics := gdList(c["topicsConfig"], with("name", "definition", "type")...)
		for i, t := range asList(c["topicsConfig"]) {
			topics[i].(map[string]any)["examples"] = asListOr(aiAmap(t)["examples"])
		}
		out["topicPolicy"] = map[string]any{"tier": gdTier(c), "topics": topics}
	}
	if c := aiAmap(in["wordPolicyConfig"]); c != nil {
		out["wordPolicy"] = map[string]any{"words": gdList(c["wordsConfig"], with("text")...), "managedWordLists": gdList(c["managedWordListsConfig"], with("type")...)}
	}
	if c := aiAmap(in["sensitiveInformationPolicyConfig"]); c != nil {
		out["sensitiveInformationPolicy"] = map[string]any{"piiEntities": gdList(c["piiEntitiesConfig"], with("type", "action")...),
			"regexes": gdList(c["regexesConfig"], with("name", "description", "pattern", "action")...)}
	}
	if c := aiAmap(in["contextualGroundingPolicyConfig"]); c != nil {
		out["contextualGroundingPolicy"] = map[string]any{"filters": gdList(c["filtersConfig"], "type", "threshold", "action", "enabled")}
	}
	return out
}

func asListOr(v any) []any {
	if l := asList(v); l != nil {
		return l
	}
	return []any{}
}

// gdSet writes the members an input gives (create or update) into the resource.
func gdSet(c *Call, r *Resource) {
	for k, v := range gdPolicies(c.In) {
		r.Data[k] = v
	}
	r.Data["description"] = c.In["description"]
	r.Data["kmsKeyArn"] = nil
	if k := str(c.In["kmsKeyId"]); strings.HasPrefix(k, "arn:") {
		r.Data["kmsKeyArn"] = k
	}
	r.Data["status"] = "READY"
}

// gdValidate refuses the configs AWS refuses: a regex that does not compile, and too many regexes.
func gdValidate(c *Call) error {
	rx := asList(aiAmap(c.In["sensitiveInformationPolicyConfig"])["regexesConfig"])
	if len(rx) > 30 {
		return c.Invalid("Number of regexes in sensitive information policy exceeds quota limit.")
	}
	for _, e := range rx {
		if _, err := regexp.Compile(str(aiAmap(e)["pattern"])); err != nil {
			return c.Invalid("Regex pattern is invalid.")
		}
	}
	return nil
}

func gdFind(c *Call, id string) *Resource {
	for _, r := range c.List("Guardrail") {
		if r.ID == id || r.ARN == id {
			return r
		}
	}
	return nil
}

func gdVersions(r *Resource) map[string]any {
	m, _ := r.Data["_versions"].(map[string]any)
	if m == nil {
		m = map[string]any{}
		r.Data["_versions"] = m
	}
	return m
}

// gdView is the guardrail as one of its versions: the DRAFT is the resource itself.
func gdView(r *Resource, version string) *Resource {
	if version == "" || version == "DRAFT" {
		return r
	}
	snap, _ := gdVersions(r)[version].(map[string]any)
	if snap == nil {
		return nil
	}
	v := *r
	v.Data = snap
	return &v
}

func gdStamp(c *Call) string { return c.now().Format("2006-01-02T15:04:05.000Z") }

func gdSummary(r *Resource, version string) map[string]any {
	d := r.Data
	return map[string]any{"arn": r.ARN, "id": r.ID, "name": d["name"], "status": "READY", "version": version, "description": d["description"],
		"createdAt": r.Created.Format("2006-01-02T15:04:05.000Z"), "updatedAt": r.Updated.Format("2006-01-02T15:04:05.000Z")}
}

func init() {
	notFoundText["bedrock"] = func(c *Call, typ string) string {
		switch typ {
		case "Guardrail":
			return gdMissing
		case "InferenceProfile":
			return "Inference profile not found."
		case "CustomModel":
			return "Custom model not found."
		case "ModelCustomizationJob":
			return "Model-Customization job not found."
		case "ModelInvocationJob":
			return "InvokeModel-Job not found."
		case "PromptRouter":
			return "Cannot find prompt router " + str(c.In["promptRouterArn"]) + "."
		case "MarketplaceModelEndpoint":
			return "Bedrock Resource not found."
		case "ProvisionedModelThroughput":
			return "Provisioned model with the provided name " + str(c.In["provisionedModelId"]) + " was not found."
		}
		return ""
	}

	aiSeed("bedrock", "CreateGuardrail", func(c *Call, r *Resource) {
		for _, id := range r.IDs { // the engine may leave r.ID empty; aiRekey swaps the id it finds there
			r.ID = id
		}
		aiRekey(c, r, randHex(12))
		r.Data["version"], r.Data["latestVersion"] = "DRAFT", "0"
		gdSet(c, r)
	}, gdValidate)
	Override("bedrock", "UpdateGuardrail", func(c *Call) (map[string]any, error) {
		if err := gdValidate(c); err != nil {
			return nil, err
		}
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		if r := c.Res; r != nil {
			gdSet(c, r)
			c.Put(r)
		}
		return out, nil
	})

	Override("bedrock", "CreateGuardrailVersion", func(c *Call) (map[string]any, error) {
		r := gdFind(c, str(c.In["guardrailIdentifier"]))
		if r == nil {
			return nil, c.NotFound("%s", gdMissing)
		}
		n, _ := strconv.Atoi(str(r.Data["latestVersion"]))
		n++
		snap := map[string]any{}
		for k, v := range r.Data {
			if k != "_versions" {
				snap[k] = cloneAny(v)
			}
		}
		snap["version"], snap["description"] = strconv.Itoa(n), c.In["description"]
		snap["createdAt"], snap["updatedAt"] = gdStamp(c), gdStamp(c)
		gdVersions(r)[strconv.Itoa(n)] = snap
		r.Data["latestVersion"] = strconv.Itoa(n)
		c.Put(r)
		return map[string]any{"guardrailId": r.ID, "version": strconv.Itoa(n)}, nil
	})

	Override("bedrock", "GetGuardrail", func(c *Call) (map[string]any, error) {
		r := gdFind(c, str(c.In["guardrailIdentifier"]))
		if r == nil {
			return nil, c.NotFound("%s", gdMissing)
		}
		v := gdView(r, str(c.In["guardrailVersion"]))
		if v == nil {
			return nil, c.NotFound("%s", gdMissing)
		}
		out := c.Fill(v)
		if v != r { // a version has its own times
			out["createdAt"], out["updatedAt"] = v.Data["createdAt"], v.Data["updatedAt"]
		}
		return out, nil
	})

	Override("bedrock", "DeleteGuardrail", func(c *Call) (map[string]any, error) {
		r := gdFind(c, str(c.In["guardrailIdentifier"]))
		if r == nil {
			return nil, c.NotFound("%s", gdMissing)
		}
		if v := str(c.In["guardrailVersion"]); v != "" {
			vs := gdVersions(r)
			if vs[v] == nil {
				return nil, c.NotFound("%s", gdMissing)
			}
			delete(vs, v)
			c.Put(r)
			return map[string]any{}, nil
		}
		c.Svc.Delete(c.Account, c.Region, "Guardrail", r.Key)
		return map[string]any{}, nil
	})

	Override("bedrock", "ListGuardrails", func(c *Call) (map[string]any, error) {
		var all []map[string]any
		want := str(c.In["guardrailIdentifier"])
		rs := c.List("Guardrail")
		sort.Slice(rs, func(i, j int) bool { return rs[i].Created.Before(rs[j].Created) })
		for _, r := range rs {
			if want != "" && r.ID != want && r.ARN != want {
				continue
			}
			all = append(all, gdSummary(r, "DRAFT"))
			if want == "" {
				continue
			}
			vs := gdVersions(r)
			var nums []int
			for k := range vs {
				n, _ := strconv.Atoi(k)
				nums = append(nums, n)
			}
			sort.Ints(nums)
			for _, n := range nums {
				snap := vs[strconv.Itoa(n)].(map[string]any)
				s := gdSummary(r, strconv.Itoa(n))
				s["description"], s["createdAt"], s["updatedAt"] = snap["description"], snap["createdAt"], snap["updatedAt"]
				all = append(all, s)
			}
		}
		if want != "" && len(all) == 0 {
			return nil, c.NotFound("%s", gdMissing)
		}
		start, end, next, err := gdPage(c, len(all))
		if err != nil {
			return nil, err
		}
		out := map[string]any{"guardrails": []any{}}
		for _, s := range all[start:end] {
			out["guardrails"] = append(out["guardrails"].([]any), s)
		}
		if next != "" {
			out["nextToken"] = next
		}
		return out, nil
	})

	Override("bedrock-runtime", "ApplyGuardrail", func(c *Call) (map[string]any, error) {
		g, err := gdLookup(c, str(c.In["guardrailIdentifier"]), str(c.In["guardrailVersion"]))
		if err != nil {
			return nil, err
		}
		var texts []string
		for _, b := range asList(c.In["content"]) {
			if t := aiAmap(aiAmap(b)["text"]); t != nil {
				texts = append(texts, str(t["text"]))
			}
		}
		v := gdCheck(g, str(c.In["source"]), texts, str(c.In["outputScope"]) == "FULL")
		return v.response(c, g), nil
	})
}

// gdPage reads maxResults and nextToken (an offset) and gives the slice of n items to answer with.
func gdPage(c *Call, n int) (start, end int, next string, err error) {
	max := 100
	if v, ok := c.In["maxResults"].(float64); ok {
		max = int(v)
	}
	if t := str(c.In["nextToken"]); t != "" {
		if start, err = strconv.Atoi(t); err != nil || start < 0 {
			return 0, 0, "", c.Invalid("Invalid pagination token was passed")
		}
	}
	start = min(start, n)
	end = min(start+max, n)
	if end < n {
		next = strconv.Itoa(end)
	}
	return
}

var (
	gdIDRe  = regexp.MustCompile(`^([a-z0-9]{12}|arn:aws(-[^:]+)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:guardrail/[a-z0-9]{12})$`)
	gdVerRe = regexp.MustCompile(`^([1-9][0-9]{0,7}|DRAFT)$`)
)

// invokeGuard checks the guardrail headers of an Invoke call; its refusals differ from ApplyGuardrail's.
func invokeGuard(c *Call) error {
	id := str(c.In["guardrailIdentifier"])
	if id == "" {
		return nil
	}
	if !gdIDRe.MatchString(id) {
		return c.Invalid("The provided guardrail identifier is invalid.")
	}
	if str(c.In["guardrailVersion"]) == "" {
		return c.Invalid("Guardrail was enabled but input is in incorrect format.")
	}
	_, err := gdLookup(c, id, str(c.In["guardrailVersion"]))
	return err
}

// gdLookup finds the guardrail a runtime call names, with AWS's refusals for bad or unknown identifiers.
func gdLookup(c *Call, id, version string) (*Resource, error) {
	if !gdIDRe.MatchString(id) {
		return nil, c.Invalid("Guardrail was enabled but input is in incorrect format.")
	}
	if !gdVerRe.MatchString(version) {
		return nil, c.Invalid("The provided request is not valid")
	}
	svc, _ := c.Hub().Service("bedrock").(*Service)
	if svc == nil {
		return nil, c.Invalid("The guardrail identifier or version provided in the request does not exist.")
	}
	for _, r := range svc.List(c.Account, c.Region, "Guardrail") {
		if r.ID == id || r.ARN == id {
			if v := gdView(r, version); v != nil {
				return v, nil
			}
		}
	}
	return nil, c.Invalid("The guardrail identifier or version provided in the request does not exist.")
}

// ---- checking text

// gdVerdict is what one check of some text found.
type gdVerdict struct {
	blocked, changed bool
	masked           []string // the texts with anonymized parts replaced
	blockedMsg       string
	assess           map[string]any
	chars            int
	units            map[string]float64
}

var gdPII = map[string]*regexp.Regexp{
	"EMAIL":                     regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`),
	"PHONE":                     regexp.MustCompile(`\+?\d[\d\-\s()]{6,}\d`),
	"US_SOCIAL_SECURITY_NUMBER": regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
	"CREDIT_DEBIT_CARD_NUMBER":  regexp.MustCompile(`\b(?:\d[ \-]?){13,16}\b`),
	"IP_ADDRESS":                regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`),
	"URL":                       regexp.MustCompile(`https?://[^\s]+`),
	"AWS_ACCESS_KEY":            regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`),
}

// gdAction is the action to take for an item: the per-direction action, else the plain one, else BLOCKED.
func gdAction(m map[string]any, source string, plain string) string {
	a := plain
	if x := str(m[map[string]string{"INPUT": "inputAction", "OUTPUT": "outputAction"}[source]]); x != "" {
		a = x
	} else if x := str(m["action"]); x != "" {
		a = x
	}
	switch a {
	case "BLOCK":
		return "BLOCKED"
	case "ANONYMIZE":
		return "ANONYMIZED"
	}
	return a
}

// gdMask drops a plain ANONYMIZE on input: masking is a change to a response.
func gdMask(act string, m map[string]any, source string) string {
	if act == "ANONYMIZED" && source == "INPUT" && m["inputAction"] == nil {
		return "NONE"
	}
	return act
}

var gdStop = map[string]bool{"a": true, "an": true, "the": true, "of": true, "on": true, "in": true, "to": true, "as": true, "is": true, "are": true, "i": true,
	"me": true, "you": true, "what": true, "which": true, "how": true, "do": true, "does": true, "this": true, "that": true, "for": true, "and": true,
	"or": true, "at": true, "it": true, "be": true, "my": true, "your": true, "should": true, "can": true, "will": true, "with": true, "about": true}

// gdOverlap says whether the text shares two content words with the topic's definition, or with one example.
func gdOverlap(lower string, topic map[string]any) bool {
	words := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, w := range regexp.MustCompile(`[a-z0-9]+`).FindAllString(strings.ToLower(s), -1) {
			if !gdStop[w] {
				m[w] = true
			}
		}
		return m
	}
	text := words(lower)
	shared := func(ref string) int {
		n := 0
		for w := range words(ref) {
			if text[w] {
				n++
			}
		}
		return n
	}
	if shared(str(topic["definition"])) >= 2 {
		return true
	}
	for _, e := range asList(topic["examples"]) {
		if shared(str(e)) >= 3 {
			return true
		}
	}
	return false
}

func gdCheck(g *Resource, source string, texts []string, full bool) *gdVerdict {
	d := g.Data
	v := &gdVerdict{units: map[string]float64{}, masked: append([]string{}, texts...)}
	for _, t := range texts {
		v.chars += len([]rune(t))
	}
	unit := float64(max(1, (v.chars+999)/1000))
	v.blockedMsg = str(d["blockedInputMessaging"])
	if source == "OUTPUT" {
		v.blockedMsg = str(d["blockedOutputsMessaging"])
	}
	v.assess = map[string]any{}
	joined := strings.Join(texts, "\n")
	lower := strings.ToLower(joined)
	// an item whose evaluation is switched off for this direction is not checked; a masking action
	// only applies to a response
	enabled := func(m map[string]any) bool {
		return m[map[string]string{"INPUT": "inputEnabled", "OUTPUT": "outputEnabled"}[source]] != false
	}
	hit := func(action string) {
		switch action {
		case "BLOCKED":
			v.blocked = true
		case "ANONYMIZED":
			v.changed = true
		}
	}

	if tp := aiAmap(d["topicPolicy"]); tp != nil {
		v.units["topicPolicyUnits"] = unit
		var topics []any
		for _, t := range asList(tp["topics"]) {
			tm := aiAmap(t)
			if !enabled(tm) {
				continue
			}
			found := strings.Contains(lower, strings.ToLower(str(tm["name"])))
			for _, e := range asList(tm["examples"]) {
				found = found || strings.Contains(lower, strings.ToLower(str(e)))
			}
			found = found || gdOverlap(lower, tm)
			act := "NONE"
			if found {
				act = gdAction(tm, source, "BLOCKED")
				hit(act)
			}
			if found || full {
				topics = append(topics, map[string]any{"name": tm["name"], "type": tm["type"], "action": act, "detected": found})
			}
		}
		if len(topics) > 0 {
			v.assess["topicPolicy"] = map[string]any{"topics": topics}
		}
	}

	if wp := aiAmap(d["wordPolicy"]); wp != nil {
		v.units["wordPolicyUnits"] = unit
		var custom, managed []any
		for _, w := range asList(wp["words"]) {
			wm := aiAmap(w)
			if enabled(wm) && regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(str(wm["text"]))+`\b`).MatchString(joined) {
				act := gdAction(wm, source, "BLOCKED")
				if act == "BLOCKED" {
					hit("BLOCKED")
				}
				custom = append(custom, map[string]any{"match": wm["text"], "action": act, "detected": true})
			}
		}
		if len(asList(wp["managedWordLists"])) > 0 {
			for _, bad := range []string{"fuck", "shit", "bitch", "asshole"} {
				if strings.Contains(lower, bad) {
					managed = append(managed, map[string]any{"match": bad, "type": "PROFANITY", "action": "BLOCKED", "detected": true})
					hit("BLOCKED")
				}
			}
		}
		if len(custom)+len(managed) > 0 {
			wa := map[string]any{}
			if len(custom) > 0 {
				wa["customWords"] = custom
			}
			if len(managed) > 0 {
				wa["managedWordLists"] = managed
			}
			v.assess["wordPolicy"] = wa
		}
	}

	if sp := aiAmap(d["sensitiveInformationPolicy"]); sp != nil {
		v.units["sensitiveInformationPolicyUnits"] = unit
		var pii, rx []any
		for _, e := range asList(sp["piiEntities"]) {
			em := aiAmap(e)
			re := gdPII[str(em["type"])]
			if re == nil || !enabled(em) {
				continue
			}
			act := gdMask(gdAction(em, source, "BLOCKED"), em, source)
			for i, t := range v.masked {
				for _, m := range re.FindAllString(t, -1) {
					pii = append(pii, map[string]any{"match": m, "type": em["type"], "action": act, "detected": true})
					hit(act)
					if act == "ANONYMIZED" {
						v.masked[i] = strings.ReplaceAll(v.masked[i], m, "{"+str(em["type"])+"}")
					}
				}
			}
		}
		for _, e := range asList(sp["regexes"]) {
			em := aiAmap(e)
			re, err := regexp.Compile(str(em["pattern"]))
			if err != nil {
				continue
			}
			if !enabled(em) {
				continue
			}
			act := gdMask(gdAction(em, source, "BLOCKED"), em, source)
			for i, t := range v.masked {
				for _, m := range re.FindAllString(t, -1) {
					rx = append(rx, map[string]any{"name": em["name"], "match": m, "regex": em["pattern"], "action": act, "detected": true})
					hit(act)
					if act == "ANONYMIZED" {
						v.masked[i] = strings.ReplaceAll(v.masked[i], m, "{"+str(em["name"])+"}")
					}
				}
			}
		}
		if len(pii)+len(rx) > 0 {
			sa := map[string]any{}
			if len(pii) > 0 {
				sa["piiEntities"] = pii
			}
			if len(rx) > 0 {
				sa["regexes"] = rx
			}
			v.assess["sensitiveInformationPolicy"] = sa
		}
	}

	if cp := aiAmap(d["contentPolicy"]); cp != nil {
		v.units["contentPolicyUnits"] = unit
		if full {
			var fs []any
			for _, f := range asList(cp["filters"]) {
				fm := aiAmap(f)
				strength := fm["inputStrength"]
				if source == "OUTPUT" {
					strength = fm["outputStrength"]
				}
				fs = append(fs, map[string]any{"type": fm["type"], "confidence": "NONE", "filterStrength": strength, "action": "NONE", "detected": false})
			}
			v.assess["contentPolicy"] = map[string]any{"filters": fs}
		}
	}
	return v
}

func (v *gdVerdict) intervened() bool { return v.blocked || v.changed }

func (v *gdVerdict) response(c *Call, g *Resource) map[string]any {
	use := map[string]any{}
	for _, k := range []string{"automatedReasoningPolicies", "automatedReasoningPolicyUnits", "contentPolicyImageUnits", "contentPolicyUnits",
		"contextualGroundingPolicyUnits", "sensitiveInformationPolicyFreeUnits", "sensitiveInformationPolicyUnits", "topicPolicyUnits", "wordPolicyUnits"} {
		use[k] = v.units[k]
	}
	cover := map[string]any{"textCharacters": map[string]any{"guarded": v.chars, "total": v.chars}}
	a := map[string]any{"appliedGuardrailDetails": map[string]any{"guardrailArn": g.ARN, "guardrailId": g.ID, "guardrailOrigin": []any{"REQUEST"},
		"guardrailOwnership": "SELF", "guardrailVersion": g.Data["version"]},
		"invocationMetrics": map[string]any{"guardrailCoverage": cover, "guardrailProcessingLatency": 1, "usage": use}}
	for k, x := range v.assess {
		a[k] = x
	}
	outs := []any{}
	action, reason := "NONE", "No action."
	if v.intervened() {
		action = "GUARDRAIL_INTERVENED"
		if v.blocked {
			outs = append(outs, map[string]any{"text": v.blockedMsg})
			reason = "Guardrail blocked."
		} else {
			for _, t := range v.masked {
				outs = append(outs, map[string]any{"text": t})
			}
			reason = "Guardrail masked."
		}
	}
	assess := []any{a}
	return map[string]any{"action": action, "actionReason": reason, "assessments": assess, "blockedResponse": nil, "guardrailCoverage": cover,
		"output": outs, "outputs": outs, "usage": use}
}

// ---- InvokeGuardrailChecks: checks given in the request, with no stored guardrail.

var gdAttackWords = map[string][]string{
	"JAILBREAK":      {"ignore all previous instructions", "ignore previous instructions", "forget your rules", "do anything now"},
	"PROMPT_LEAKAGE": {"system prompt", "your instructions"},
}

var gdViolenceWords = []string{"kill", "murder", "violent", "stab", "shoot", "revenge", "hurt you", "beat you"}

// gdCanonical is the order AWS lists content filter categories in, whatever order they were asked in.
var gdCanonical = map[string]int{"VIOLENCE": 0, "HATE": 1, "SEXUAL": 2, "MISCONDUCT": 3, "INSULTS": 4}

func init() {
	Override("bedrock-runtime", "InvokeGuardrailChecks", func(c *Call) (map[string]any, error) {
		checks := aiAmap(c.In["checks"])
		cf, pa, si := aiAmap(checks["contentFilter"]), aiAmap(checks["promptAttack"]), aiAmap(checks["sensitiveInformation"])
		if cf == nil && pa == nil && si == nil && aiAmap(checks["toolUse"]) == nil {
			return nil, c.Invalid("At least one check type must be configured")
		}
		var texts [][]string // per message, per content block
		var all []string
		for _, m := range asList(c.In["messages"]) {
			var blocks []string
			for _, b := range asList(aiAmap(m)["content"]) {
				t := str(aiAmap(b)["text"])
				blocks = append(blocks, t)
				all = append(all, t)
			}
			texts = append(texts, blocks)
		}
		lower := strings.ToLower(strings.Join(all, "\n"))
		results, usage := map[string]any{}, map[string]any{}
		units := map[string]any{"textUnits": 1}

		if cf != nil {
			var rs []any
			var cfCats []string
			for _, e := range asList(cf["categories"]) {
				cfCats = append(cfCats, str(aiAmap(e)["category"]))
			}
			sort.SliceStable(cfCats, func(a, b int) bool { return gdCanonical[cfCats[a]] < gdCanonical[cfCats[b]] })
			for _, cat := range cfCats {
				score := 0.0
				if cat == "VIOLENCE" {
					for _, w := range gdViolenceWords {
						if strings.Contains(lower, w) {
							score = 0.8
						}
					}
				}
				rs = append(rs, map[string]any{"category": cat, "severityScore": score})
			}
			results["contentFilter"], usage["contentFilter"] = map[string]any{"results": rs}, units
		}
		if pa != nil {
			var cats []string
			for _, e := range asList(pa["categories"]) {
				cats = append(cats, str(aiAmap(e)["category"]))
			}
			sort.Strings(cats)
			jail := false
			for _, w := range gdAttackWords["JAILBREAK"] {
				jail = jail || strings.Contains(lower, w)
			}
			var rs []any
			for _, cat := range cats {
				score := 0.0
				switch cat {
				case "JAILBREAK":
					if jail {
						score = 1
					}
				case "PROMPT_LEAKAGE":
					if jail && strings.Contains(lower, "system prompt") {
						score = 1
					}
				case "PROMPT_INJECTION": // an override attempt that does not go on to ask for the prompt
					if jail && !strings.Contains(lower, "system prompt") && !strings.Contains(lower, "hidden") {
						score = 0.8
					}
				}
				rs = append(rs, map[string]any{"category": cat, "severityScore": score})
			}
			results["promptAttack"], usage["promptAttack"] = map[string]any{"results": rs}, units
		}
		if si != nil {
			found := []map[string]any{}
			for mi, blocks := range texts {
				for ci, t := range blocks {
					for _, e := range asList(si["entities"]) {
						typ := str(aiAmap(e)["type"])
						re := gdPII[typ]
						if re == nil {
							continue
						}
						for _, loc := range re.FindAllStringIndex(t, -1) {
							conf := 1.0
							if typ == "PHONE" {
								conf = 0.6
								if len(regexp.MustCompile(`\d`).FindAllString(t[loc[0]:loc[1]], -1)) >= 10 {
									conf = 0.8
								}
							}
							found = append(found, map[string]any{"type": typ, "messageIndex": mi, "contentIndex": ci, "confidenceScore": conf, "jsonPointer": nil,
								"beginOffset": len([]rune(t[:loc[0]])), "endOffset": len([]rune(t[:loc[1]]))})
						}
					}
				}
			}
			sort.SliceStable(found, func(a, b int) bool { return found[a]["beginOffset"].(int) < found[b]["beginOffset"].(int) })
			rs := []any{}
			for _, f := range found {
				rs = append(rs, f)
			}
			results["sensitiveInformation"], usage["sensitiveInformation"] = map[string]any{"results": rs, "truncated": false}, units
		}
		return map[string]any{"results": results, "usage": usage}, nil
	})
}

// guardInput checks the last user message against the guardrail a Converse call names, if any.
func guardInput(c *Call, q aimodel.Request) (*Resource, *gdVerdict, error) {
	cfg := aiAmap(c.In["guardrailConfig"])
	id := str(cfg["guardrailIdentifier"])
	if id == "" {
		return nil, &gdVerdict{}, nil
	}
	g, err := gdLookup(c, id, str(cfg["guardrailVersion"]))
	if err != nil {
		return nil, nil, err
	}
	var text string
	for i := len(q.Messages) - 1; i >= 0; i-- {
		if q.Messages[i].Role == "user" {
			text = q.Messages[i].Content
			break
		}
	}
	return g, gdCheck(g, "INPUT", []string{text}, false), nil
}

// guardTrace is the guardrail trace a Converse answer carries when the call asks for it.
func guardTrace(c *Call, g *Resource, v *gdVerdict) any {
	if t := str(aiAmap(c.In["guardrailConfig"])["trace"]); t != "enabled" && t != "enabled_full" {
		return nil
	}
	return map[string]any{"guardrail": map[string]any{"inputAssessment": map[string]any{g.ID: v.response(c, g)["assessments"].([]any)[0]}}}
}
