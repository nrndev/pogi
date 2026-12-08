package generic

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/nrndev/pogi/internal/aimodel"
	"github.com/nrndev/pogi/internal/core"
)

// Bedrock Agents runtime, the rest: knowledge base checks, agent memory, flows that do not exist, prompt
// optimization, reranking and the agentic retrieve stream.
//
// ponytail: pogi runs no flow executions, so a flow that exists answers with the engine's placeholder;
// OptimizePrompt rewrites with one model call; Rerank scores by words shared with the query.

func kbID(v string) string {
	if i := strings.LastIndex(v, "knowledge-base/"); i >= 0 {
		return v[i+len("knowledge-base/"):]
	}
	return v
}

// kbCheck refuses a knowledge base that does not exist, in AWS's words.
func kbCheck(c *Call, id string) error {
	id = kbID(id)
	if ctl := agentControl(c); ctl == nil || ctl.Get(c.Account, c.Region, "KnowledgeBase", id) == nil {
		return c.NotFound("Knowledge Base with id %s does not exist", id)
	}
	return nil
}

// streamError makes a call answer 200 with one error message in an event stream, as AWS does for the
// streaming flow and agent calls.
func streamError(c *Call, kind, msg string) {
	c.Stream = func(w http.ResponseWriter) {
		aiWriteEvents(w, nil, []aiEvent{{"!" + kind, map[string]any{"message": msg}}})
	}
}

func flowCheck(c *Call) (missing string) {
	id := str(c.In["flowIdentifier"])
	if i := strings.LastIndex(id, "flow/"); i >= 0 {
		id = id[i+len("flow/"):]
	}
	if ctl := agentControl(c); ctl == nil || ctl.Get(c.Account, c.Region, "Flow", id) == nil {
		return "Resource not found, type: Flow"
	}
	return ""
}

var rerankModelARN = regexp.MustCompile(`^arn:aws(-[^:]+)?:bedrock:[a-z0-9-]{1,20}::foundation-model/[a-z0-9.-]+(:[0-9]+)?$`)

const optimizeMsg = "Input validation failed. Check your request parameters and retry the request. "

func init() {
	for _, op := range []string{"CheckIngestedDocumentAcl", "GetIngestedDocumentAcl", "GetDocumentContent"} {
		Override("bedrock-agent-runtime", op, func(c *Call) (map[string]any, error) {
			if c.Op == "GetDocumentContent" && c.In["mediaId"] != nil && str(c.In["outputFormat"]) == "EXTRACTED" {
				return nil, c.Invalid("OutputFormat EXTRACTED cannot be used when mediaId is supplied")
			}
			if err := kbCheck(c, str(c.In["knowledgeBaseId"])); err != nil {
				return nil, err
			}
			return c.Default()
		})
	}
	Override("bedrock-agent-runtime", "RetrieveAndGenerateStream", func(c *Call) (map[string]any, error) {
		kb := aiAmap(aiAmap(c.In["retrieveAndGenerateConfiguration"])["knowledgeBaseConfiguration"])
		if id := str(kb["knowledgeBaseId"]); id != "" {
			if err := kbCheck(c, id); err != nil {
				return nil, err
			}
		}
		return c.Default()
	})
	Override("bedrock-agent-runtime", "GenerateQuery", func(c *Call) (map[string]any, error) {
		kb := aiAmap(aiAmap(aiAmap(c.In["transformationConfiguration"])["textToSqlConfiguration"])["knowledgeBaseConfiguration"])
		if arn := str(kb["knowledgeBaseArn"]); arn != "" {
			if err := kbCheck(c, arn); err != nil {
				return nil, err
			}
		}
		return c.Default()
	})
	for _, op := range []string{"GetAgentMemory", "DeleteAgentMemory"} {
		Override("bedrock-agent-runtime", op, func(c *Call) (map[string]any, error) {
			ctl, id, alias := agentControl(c), str(c.In["agentId"]), str(c.In["agentAliasId"])
			if ctl == nil || ctl.Get(c.Account, c.Region, "Agent", id) == nil ||
				ctl.Get(c.Account, c.Region, "AgentAlias", id+"/"+alias) == nil && alias != "TSTALIASID" {
				return nil, c.NotFound("Agent or Alias not found.")
			}
			return c.Default()
		})
	}

	// flows: pogi keeps no executions, so the ones asked for never exist
	for _, op := range []string{"StartFlowExecution", "ListFlowExecutions"} {
		Override("bedrock-agent-runtime", op, func(c *Call) (map[string]any, error) {
			if m := flowCheck(c); m != "" {
				return nil, c.NotFound("%s", m)
			}
			return c.Default()
		})
	}
	for _, op := range []string{"GetFlowExecution", "ListFlowExecutionEvents", "StopFlowExecution", "GetExecutionFlowSnapshot"} {
		Override("bedrock-agent-runtime", op, func(c *Call) (map[string]any, error) {
			return nil, c.NotFound("Resource not found, type: FlowExecution")
		})
	}
	Override("bedrock-agent-runtime", "InvokeFlow", func(c *Call) (map[string]any, error) {
		if m := flowCheck(c); m != "" {
			streamError(c, "resourceNotFoundException", m)
			return nil, nil
		}
		return c.Default()
	})

	Override("bedrock-agent-runtime", "OptimizePrompt", func(c *Call) (map[string]any, error) {
		text := str(aiAmap(aiAmap(c.In["input"])["textPrompt"])["text"])
		if strings.TrimSpace(text) == "" {
			return nil, c.Invalid("%sInput Prompt is malformed/empty", optimizeMsg)
		}
		if n := len([]rune(text)) / 4; n > 10000 { // AWS counts a token as four characters
			return nil, c.Invalid("%sThe input you've provided is %d tokens, which exceeds the maximum prompt length of 10000 tokens. Shorten your input and try again.", optimizeMsg, n)
		}
		id := str(c.In["targetModelId"])
		if p := strings.Split(id, ":"); strings.HasPrefix(id, "arn:") && len(p) > 3 && p[3] != c.Region {
			return nil, c.Invalid("Invalid ARN format: Incorrect region/partition.")
		}
		if err := checkModelID(c, id); err != nil {
			if e, ok := err.(*core.Error); ok && e.Status == http.StatusBadRequest {
				return nil, c.Invalid("%sInvalid model ID: The provided model identifier is invalid.", optimizeMsg)
			}
		}
		if k := modelKey(id); retiredModels[k] || k != id && !strings.HasPrefix(id, "arn:") { // a retired model, or a Region-prefixed profile id
			return nil, c.Invalid("%sModel not found: %s", optimizeMsg, id)
		}
		r, err := ask(c, id, aimodel.Request{System: "Rewrite the user's prompt so that it is clearer and works well for the target model. Reply with the rewritten prompt only.", Messages: []aimodel.Message{{Role: "user", Content: text}}})
		if err != nil {
			return nil, err
		}
		c.Stream = func(w http.ResponseWriter) {
			aiWriteEvents(w, nil, []aiEvent{
				{"analyzePromptEvent", map[string]any{"message": "Analyzed the prompt."}},
				{"optimizedPromptEvent", map[string]any{"optimizedPrompt": map[string]any{"textPrompt": map[string]any{"text": r.Text}}}},
			})
		}
		return nil, nil
	})

	Override("bedrock-agent-runtime", "Rerank", rerank)

	Override("bedrock-agent-runtime", "AgenticRetrieveStream", func(c *Call) (map[string]any, error) {
		cfg := aiAmap(c.In["agenticRetrieveConfiguration"])
		if g := aiAmap(aiAmap(c.In["policyConfiguration"])["bedrockGuardrailConfiguration"]); len(g) > 0 && str(cfg["foundationModelType"]) != "CUSTOM" {
			return nil, c.Invalid("Guardrail is only supported when foundationModelType is CUSTOM.")
		}
		if v, set := cfg["maxAgentIteration"]; set && aiNum(v) == 0 && c.In["generateResponse"] == true {
			return nil, c.Invalid("generateResponse must be false when maxAgentIteration is 0, because generating a response requires at least one LLM call.")
		}
		query := ""
		for _, m := range asList(c.In["messages"]) {
			t := str(aiAmap(aiAmap(m)["content"])["text"])
			if len([]rune(t)) > 10000 {
				return nil, c.Invalid("Message content text must not exceed 10000 characters.")
			}
			query = t
		}
		seen := map[string]bool{}
		var ids []string
		for _, r := range asList(c.In["retrievers"]) {
			id := str(aiAmap(aiAmap(aiAmap(r)["configuration"])["knowledgeBase"])["knowledgeBaseId"])
			if seen[id] {
				return nil, c.Invalid("Duplicate knowledge base ID found.")
			}
			seen[id] = true
			ids = append(ids, id)
		}
		var results []any
		for _, id := range ids {
			if err := kbCheck(c, id); err != nil {
				return nil, err
			}
			results = append(results, passages(id, query, 3)...)
		}
		c.Stream = func(w http.ResponseWriter) {
			aiWriteEvents(w, nil, []aiEvent{{"result", map[string]any{"results": results}}})
		}
		return nil, nil
	})
}

func wordSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		out[w] = true
	}
	return out
}

func rerank(c *Call) (map[string]any, error) {
	bad := func(format string, a ...any) (map[string]any, error) { return nil, c.Invalid(format, a...) }
	cfg := aiAmap(aiAmap(c.In["rerankingConfiguration"])["bedrockRerankingConfiguration"])
	model := aiAmap(cfg["modelConfiguration"])
	if arn := str(model["modelArn"]); !rerankModelARN.MatchString(arn) {
		return bad("The provided model ARN for reranking is invalid. Please, use a valid model ARN. Also check the model ARN follows this format: arn:<partition>:bedrock:<region>::foundation-model/<model-id>")
	}
	var docs []string
	kind := ""
	for _, s := range asList(c.In["sources"]) {
		in := aiAmap(aiAmap(s)["inlineDocumentSource"])
		t := str(in["type"])
		if kind != "" && t != kind {
			return bad("All provided rerank sources must be of type TEXT or type JSON.")
		}
		kind = t
		switch t {
		case "TEXT":
			if in["textDocument"] == nil {
				return bad("The textDocument field is null for a provided TEXT source.")
			}
			docs = append(docs, str(aiAmap(in["textDocument"])["text"]))
		case "JSON":
			j, ok := in["jsonDocument"].(map[string]any)
			if !ok {
				return bad("The jsonDocument field is null for a provided JSON source.")
			}
			if _, has := j["text"]; !has && aiAmap(model["additionalModelRequestFields"])["rankFields"] == nil {
				return bad("JSON documents must contain the key text if no rank fields are provided.")
			}
			docs = append(docs, str(j["text"]))
		}
	}
	n := int(aiNum(cfg["numberOfResults"]))
	if n > len(docs) {
		return bad("Cannot provide numberOfResults value that exceeds the number of sources.")
	}
	if n == 0 {
		n = len(docs)
	}
	q := wordSet(str(aiAmap(aiAmap(asListFirst(c.In["queries"]))["textQuery"])["text"]))
	type hit struct {
		i int
		s float64
	}
	hits := make([]hit, len(docs))
	for i, d := range docs {
		shared := 0
		for w := range wordSet(d) {
			if q[w] {
				shared++
			}
		}
		hits[i] = hit{i, (float64(shared) + 0.01) / (float64(len(q)) + 1) / 2}
	}
	sort.SliceStable(hits, func(a, b int) bool { return hits[a].s > hits[b].s })
	out := []any{}
	for _, h := range hits[:n] {
		out = append(out, map[string]any{"index": h.i, "relevanceScore": h.s})
	}
	return map[string]any{"results": out}, nil
}

func asListFirst(v any) any {
	if l := asList(v); len(l) > 0 {
		return l[0]
	}
	return nil
}
