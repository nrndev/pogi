package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
)

// pairs is a flag that can be given more than once: --context key=value.
type pairs map[string]string

func (p *pairs) String() string { return "" }
func (p *pairs) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return fmt.Errorf("%q is not key=value", v)
	}
	if *p == nil {
		*p = pairs{}
	}
	(*p)[k] = val
	return nil
}

// iamCmd is pogi iam: the IAM mode, who exists and what each may do, simulations, the decision log and the
// least-privilege policy pogi generated. It calls /_pogi/api/iam.
func iamCmd(args []string) error {
	fs := flag.NewFlagSet("iam", flag.ContinueOnError)
	setUsage(fs, "See and test IAM on every cloud: the mode, identities, what each may do, whether it may do one thing, the would-deny log and the policy pogi generated from what an identity really called.",
		"pogi iam mode [off|soft|strict]\npogi iam ls [--cloud C] [--account ID]\npogi iam access <identity> --cloud C [--account ID]\npogi iam simulate <identity> <action> [resource] --cloud C [--account ID] [--context key=value]\npogi iam decisions [--cloud C] [--account ID] [--limit N]\npogi iam policy <identity> --cloud C [--account ID] [--format F] [--custom] [--attach]",
		"pogi iam simulate arn:aws:iam::000000000000:user/alice sqs:SendMessage --cloud aws\npogi iam policy user:alice@example.com --cloud gcp")
	ep := endpointFlag(fs)
	asJSON := fs.Bool("json", false, "print the answer as JSON")
	cloud := fs.String("cloud", "", "aws, gcp or azure (needed by access, simulate and policy)")
	account := fs.String("account", "", "the AWS account, Google project or Azure subscription (default: the cloud's default one)")
	limit := fs.Int("limit", 0, "decisions: how many, newest first (1 to 1000; default 50)")
	format := fs.String("format", "", "policy: aws json or terraform; gcp gcloud or terraform; azure json or cli (the first is the default)")
	custom := fs.Bool("custom", false, "policy, gcp: one custom role with exactly the permissions, not predefined roles")
	attach := fs.Bool("attach", false, "policy: attach the generated policy to the identity")
	var ctx pairs
	fs.Var(&ctx, "context", "simulate: a condition key and value, key=value (aws: any key; gcp: time=RFC3339; azure: data=true). Repeatable")
	if len(args) > 0 && isHelp(args[0]) {
		args = []string{"-h"}
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return usagef("iam: say what to do: mode, ls, access, simulate, decisions or policy (pogi iam -h)")
	}
	sub, pos := pos[0], pos[1:]
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	takes := map[string][]string{
		"mode": {"json"}, "ls": {"json", "cloud", "account"}, "access": {"json", "cloud", "account"},
		"simulate": {"json", "cloud", "account", "context"}, "decisions": {"json", "cloud", "account", "limit"},
		"policy": {"json", "cloud", "account", "format", "custom", "attach"},
	}
	want, ok := takes[sub]
	if !ok {
		return usagef("iam: unknown command %q (mode, ls, access, simulate, decisions or policy)", sub)
	}
	for f := range set {
		if f != "endpoint" && !contains(want, f) {
			return usagef("iam %s: --%s does not work with it", sub, f)
		}
	}
	n := map[string][2]int{"mode": {0, 1}, "ls": {0, 0}, "access": {1, 1}, "simulate": {2, 3}, "decisions": {0, 0}, "policy": {1, 1}}[sub] // fewest and most arguments
	if len(pos) < n[0] || len(pos) > n[1] {
		return usagef("usage: %s", map[string]string{"mode": "pogi iam mode [off|soft|strict]", "ls": "pogi iam ls [--cloud C] [--account ID]",
			"access": "pogi iam access <identity> --cloud C [--account ID]", "simulate": "pogi iam simulate <identity> <action> [resource] --cloud C [--account ID]",
			"decisions": "pogi iam decisions [--cloud C] [--account ID] [--limit N]", "policy": "pogi iam policy <identity> --cloud C [--account ID] [--attach]"}[sub])
	}
	query := func(extra ...string) string {
		v := url.Values{}
		for i := 0; i+1 < len(extra); i += 2 {
			if extra[i+1] != "" {
				v.Set(extra[i], extra[i+1])
			}
		}
		if *cloud != "" {
			v.Set("cloud", *cloud)
		}
		if *account != "" {
			v.Set("account", *account)
		}
		if len(v) == 0 {
			return ""
		}
		return "?" + v.Encode()
	}
	// call asks the API. With --json it prints the answer as the API gave it and says so (done).
	call := func(method, path string, body any, out any) (done bool, err error) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		var raw json.RawMessage
		if err := api(*ep, method, path, rd, &raw); err != nil {
			return false, err
		}
		if *asJSON {
			var v any
			json.Unmarshal(raw, &v)
			return true, printJSON(v)
		}
		return false, json.Unmarshal(raw, out)
	}
	const base = "/_pogi/api/iam"
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	switch sub {
	case "mode":
		var out struct {
			Mode     string
			Accounts []struct{ Cloud, ID, Name, Status, IAM, IAMMode string }
		}
		if len(pos) == 1 {
			if done, err := call("PUT", base, map[string]string{"mode": pos[0]}, &out); done || err != nil {
				return err
			}
			fmt.Printf("the default IAM mode is now %s\n", out.Mode)
			return nil
		}
		if done, err := call("GET", base, nil, &out); done || err != nil {
			return err
		}
		fmt.Printf("default mode: %s\n", out.Mode)
		fmt.Fprintln(tw, "CLOUD\tACCOUNT\tNAME\tSTATUS\tMODE\t")
		for _, a := range out.Accounts {
			if a.IAM != "default" {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t\n", a.Cloud, a.ID, a.Name, a.Status, a.IAM)
			}
		}
		return tw.Flush()
	case "ls":
		var out struct {
			Identities []struct{ Cloud, Account, Kind, ID, Name string }
		}
		if done, err := call("GET", base+"/identities"+query(), nil, &out); done || err != nil {
			return err
		}
		fmt.Fprintln(tw, "CLOUD\tACCOUNT\tKIND\tNAME\tID\t")
		for _, i := range out.Identities {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t\n", i.Cloud, i.Account, i.Kind, i.Name, i.ID)
		}
		return tw.Flush()
	case "access":
		var out struct {
			Identity string
			Grants   []struct{ Kind, Name, Scope, Via, Condition string }
		}
		if done, err := call("GET", base+"/access"+query("identity", pos[0]), nil, &out); done || err != nil {
			return err
		}
		fmt.Fprintln(tw, "KIND\tNAME\tSCOPE\tVIA\tCONDITION\t")
		for _, g := range out.Grants {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t\n", g.Kind, g.Name, g.Scope, g.Via, g.Condition)
		}
		return tw.Flush()
	case "simulate":
		in := map[string]any{"cloud": *cloud, "account": *account, "identity": pos[0], "action": pos[1], "context": ctx}
		if len(pos) == 3 {
			in["resource"] = pos[2]
		}
		var out struct{ Decision, Reason, By, Via string }
		if done, err := call("POST", base+"/simulate", in, &out); done || err != nil {
			return err
		}
		fmt.Println(out.Decision + ": " + out.Reason)
		if out.By != "" {
			fmt.Println("by: " + out.By)
		}
		return nil
	case "decisions":
		var out struct {
			Mode      string
			Note      string
			Decisions []struct {
				ID                                        int64
				Time, Cloud, Account, Service, Op, Detail string
			}
		}
		l := ""
		if set["limit"] {
			l = fmt.Sprint(*limit)
		}
		if done, err := call("GET", base+"/decisions"+query("limit", l), nil, &out); done || err != nil {
			return err
		}
		fmt.Fprintln(tw, "ID\tCLOUD\tACCOUNT\tSERVICE\tOP\tDECISION\t")
		for _, d := range out.Decisions {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t\n", d.ID, d.Cloud, d.Account, d.Service, d.Op, d.Detail)
		}
		if out.Note != "" {
			fmt.Fprintln(os.Stderr, "pogi:", out.Note)
		}
		return tw.Flush()
	default: // policy
		if *attach {
			var out struct{ Attachment any }
			if done, err := call("POST", base+"/policy/attach", map[string]any{"cloud": *cloud, "account": *account, "identity": pos[0], "custom": *custom}, &out); done || err != nil {
				return err
			}
			fmt.Printf("attached the generated policy to %s\n", pos[0])
			return nil
		}
		var out struct {
			Policy, Format string
			Uncovered      []string
		}
		c := ""
		if *custom {
			c = "true"
		}
		if done, err := call("GET", base+"/policy"+query("identity", pos[0], "format", *format, "custom", c), nil, &out); done || err != nil {
			return err
		}
		fmt.Print(out.Policy)
		if !strings.HasSuffix(out.Policy, "\n") {
			fmt.Println()
		}
		if len(out.Uncovered) > 0 {
			fmt.Fprintln(os.Stderr, "pogi: no predefined role carries:", strings.Join(out.Uncovered, ", "))
		}
		return nil
	}
}
