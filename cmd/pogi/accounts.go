package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"text/tabwriter"

	"github.com/nrndev/pogi/internal/core"
)

// accountsCmd is pogi accounts: the AWS accounts, Google projects and Azure subscriptions pogi knows.
func accountsCmd(args []string) error {
	fs := flag.NewFlagSet("accounts", flag.ContinueOnError)
	setUsage(fs, "List, create, rename and close AWS accounts, Google Cloud projects and Azure subscriptions, and give each its own IAM mode.",
		"pogi accounts ls [--cloud aws|gcp|azure]\npogi accounts create <aws|gcp|azure> <name> [--id ID] [--email ADDRESS] [--iam MODE]\npogi accounts set <id> [--name NAME] [--iam off|soft|strict|default]\npogi accounts rm <id>\npogi accounts reopen <id>",
		"pogi accounts create aws dev\npogi accounts set 123456789012 --iam strict")
	ep := endpointFlag(fs)
	asJSON := fs.Bool("json", false, "ls: print the accounts as JSON")
	cloud := fs.String("cloud", "", "ls: only this cloud (aws, gcp or azure)")
	id := fs.String("id", "", "create: the account id (AWS 12 digits, Google project id, Azure subscription GUID); default: a new one")
	email := fs.String("email", "", "create: the email of an AWS account (default: made from the name)")
	name := fs.String("name", "", "set: the new name")
	iam := fs.String("iam", "", "create, set: this account's IAM mode: off, soft, strict, or default for the global mode")
	if len(args) > 0 && isHelp(args[0]) {
		args = []string{"-h"}
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	sub := "ls"
	if len(pos) > 0 {
		sub, pos = pos[0], pos[1:]
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	// which flags each subcommand takes, so one that would be ignored is refused
	takes := map[string][]string{"ls": {"json", "cloud"}, "create": {"id", "email", "iam"}, "set": {"name", "iam"}, "rm": nil, "reopen": nil}
	want, ok := takes[sub]
	if !ok {
		return usagef("accounts: unknown command %q (ls, create, set, rm or reopen)", sub)
	}
	for f := range set {
		if f != "endpoint" && !contains(want, f) {
			return usagef("accounts %s: --%s does not work with it", sub, f)
		}
	}
	nargs := map[string]int{"ls": 0, "create": 2, "set": 1, "rm": 1, "reopen": 1}[sub]
	if len(pos) != nargs {
		return usagef("usage: %s", map[string]string{"ls": "pogi accounts ls [--cloud aws|gcp|azure]", "create": "pogi accounts create <aws|gcp|azure> <name> [--id ID] [--email ADDRESS]",
			"set": "pogi accounts set <id> [--name NAME] [--iam MODE]", "rm": "pogi accounts rm <id>", "reopen": "pogi accounts reopen <id>"}[sub])
	}
	path := func(id string) string { return "/_pogi/api/accounts/" + url.PathEscape(id) }
	send := func(method, p string, body any, out *core.Account) error {
		var r *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		if r == nil {
			return api(*ep, method, p, nil, out)
		}
		return api(*ep, method, p, r, out)
	}
	var row core.Account
	switch sub {
	case "ls":
		var l struct {
			IAM      string         `json:"iam"`
			Accounts []core.Account `json:"accounts"`
		}
		q := ""
		if *cloud != "" {
			q = "?cloud=" + url.QueryEscape(*cloud)
		}
		if err := api(*ep, "GET", "/_pogi/api/accounts"+q, nil, &l); err != nil {
			return err
		}
		if *asJSON {
			return printJSON(l)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "CLOUD\tID\tNAME\tSTATUS\tIAM\t")
		for _, a := range l.Accounts {
			kind, mode := "", a.IAM
			if !a.Created {
				kind = "in use, not created"
			}
			if a.IAM == "default" {
				mode = "default (" + a.IAMMode + ")"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", a.Cloud, a.ID, a.Name, a.Status, mode, kind)
		}
		return tw.Flush()
	case "create":
		in := map[string]string{"cloud": pos[0], "name": pos[1]}
		for k, v := range map[string]string{"id": *id, "email": *email, "iam": *iam} {
			if set[k] {
				in[k] = v
			}
		}
		if err := send("POST", "/_pogi/api/accounts", in, &row); err != nil {
			return err
		}
		fmt.Printf("created %s %s (%s)\n", row.Cloud, row.ID, row.Name)
		if row.Note != "" {
			fmt.Println(row.Note)
		}
	case "set":
		in := map[string]string{}
		if set["name"] {
			in["name"] = *name
		}
		if set["iam"] {
			in["iam"] = *iam
		}
		if len(in) == 0 {
			return usagef("accounts set: give --name, --iam or both")
		}
		if err := send("PATCH", path(pos[0]), in, &row); err != nil {
			return err
		}
		fmt.Printf("%s %s: name %q, IAM %s (%s)\n", row.Cloud, row.ID, row.Name, row.IAM, row.IAMMode)
	case "rm":
		if err := send("DELETE", path(pos[0]), nil, &row); err != nil {
			return err
		}
		refused := "its calls are refused now"
		if row.Cloud == core.Azure {
			refused = "its writes are refused now; reads still work"
		}
		fmt.Printf("closed %s %s: %s\n", row.Cloud, row.ID, refused)
	case "reopen":
		if err := send("POST", path(pos[0])+"/reopen", nil, &row); err != nil {
			return err
		}
		fmt.Printf("reopened %s %s\n", row.Cloud, row.ID)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// accountEnv asks the running pogi for the credential lines of an account, and of one identity in it. The note
// (an expiry, a variable to unset) goes to stderr, so `eval "$(pogi env ...)"` still reads only the lines.
func accountEnv(endpoint, account, as string) (lines []string, err error) {
	var out struct {
		Env  map[string][]string
		Note string
	}
	if err := api(endpoint, "GET", "/_pogi/api/accounts/"+url.PathEscape(account)+"/env?as="+url.QueryEscape(as), nil, &out); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, tool := range []string{"aws", "gcloud", "az", "terraform"} { // one line once, though aws and Terraform share some
		for _, l := range out.Env[tool] {
			if !seen[l] {
				seen[l] = true
				lines = append(lines, l)
			}
		}
	}
	if out.Note != "" {
		fmt.Fprintln(os.Stderr, "pogi:", out.Note)
	}
	return lines, nil
}
