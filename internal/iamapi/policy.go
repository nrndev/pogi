package iamapi

import (
	"net/http"
	"slices"

	aiam "github.com/nrndev/pogi/internal/aws/iam"
	"github.com/nrndev/pogi/internal/azure/rbac"
	"github.com/nrndev/pogi/internal/core"
	giam "github.com/nrndev/pogi/internal/gcp/iam"
)

// formats are the documents a cloud can give, the first being the default.
var formats = map[string][]string{core.AWS: {"json", "terraform"}, core.GCP: {"gcloud", "terraform"}, core.Azure: {"json", "cli"}}

func nothing(w http.ResponseWriter, who Identity) {
	fail(w, 404, "nothing recorded for %s: make calls as it first (pogi records them in every mode)", who.ID)
}

// policy is the least-privilege policy pogi generated from what the identity really called.
func (a *api) policy(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	who, account, ok := a.target(w, q.Get("cloud"), q.Get("account"), q.Get("identity"))
	if !ok {
		return
	}
	format := q.Get("format")
	if format == "" {
		format = formats[who.Cloud][0]
	}
	if !slices.Contains(formats[who.Cloud], format) {
		fail(w, 400, "format: %s takes %v, not %q", who.Cloud, formats[who.Cloud], format)
		return
	}
	custom := q.Get("custom") == "true"
	if custom && who.Cloud != core.GCP {
		fail(w, 400, "custom: only Google Cloud has the choice of one custom role")
		return
	}
	res := map[string]any{"cloud": who.Cloud, "account": account, "identity": who.ID, "format": format}
	switch who.Cloud {
	case core.AWS:
		for _, p := range aiam.Recorded(a.h) {
			if p.ARN == who.ID {
				res["policy"] = map[bool]string{true: p.Terraform(), false: p.Policy()}[format == "terraform"]
				res["calls"], res["wouldDeny"] = p.Calls, len(p.WouldDeny())
				write(w, 200, res)
				return
			}
		}
	case core.GCP:
		if pl, _, ok := giam.Preview(a.h, who.ID, custom); ok {
			res["policy"] = map[bool]string{true: pl.Terraform(), false: pl.Gcloud()}[format == "terraform"]
			res["uncovered"] = pl.Uncovered // permissions no predefined role carries
			write(w, 200, res)
			return
		}
	case core.Azure:
		for _, p := range rbac.Recorded(a.h) {
			if p.OID == who.ID {
				res["policy"] = map[bool]string{true: p.Definition().CLI(), false: p.Definition().JSON()}[format == "cli"]
				res["calls"], res["wouldDeny"] = p.Calls, len(p.WouldDeny())
				write(w, 200, res)
				return
			}
		}
	}
	nothing(w, who)
}

// attach makes the generated policy real, through the same code the console uses.
func (a *api) attach(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Cloud, Account, Identity string
		Custom                   bool
	}
	if !readJSON(w, r, &in) {
		return
	}
	who, _, ok := a.target(w, in.Cloud, in.Account, in.Identity)
	if !ok {
		return
	}
	if in.Custom && who.Cloud != core.GCP {
		fail(w, 400, "custom: only Google Cloud has the choice of one custom role")
		return
	}
	var att any
	var err error
	switch who.Cloud {
	case core.AWS:
		att, err = aiam.Attach(a.h, who.ID)
	case core.GCP:
		att, err = giam.Attach(a.h, who.ID, in.Custom)
	case core.Azure:
		att, err = rbac.Attach(a.h, who.ID)
	}
	if err != nil {
		fail(w, 409, "cannot attach: %v", err)
		return
	}
	write(w, 200, map[string]any{"cloud": who.Cloud, "identity": who.ID, "attachment": att})
}
