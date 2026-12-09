package generic

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Web apps and their customization. The customization (title, logo, favicon) of a web app is kept on the web app.

func trWebAppNeed(c *Call) error {
	if id := str(c.In["WebAppId"]); c.Get("WebApp", id) == nil {
		return trUnknown("WebApp", id)
	}
	return nil
}

// trCustomization is the stored customization of a web app, or nil.
func trCustomization(r *Resource) map[string]any { return s2Map(r.Data["_customization"]) }

func trNoCustomization(c *Call) error {
	return trNotFound("WebApp", str(c.In["WebAppId"]), fmt.Sprintf("The WebApp %s doesn't have customization", str(c.In["WebAppId"])))
}

func init() {
	for _, op := range []string{"UpdateWebApp", "DeleteWebApp", "DescribeWebApp", "DescribeWebAppCustomization", "UpdateWebAppCustomization", "DeleteWebAppCustomization"} {
		Check("transfer", op, trWebAppNeed)
	}
	// Creating a web app needs the account's Identity Center instance (sso-admin's own default one).
	Check("transfer", "CreateWebApp", func(c *Call) error {
		arn := str(s2Map(s2Map(c.In["IdentityProviderDetails"])["IdentityCenterConfig"])["InstanceArn"])
		sum := sha256.Sum256([]byte(c.Account))
		if arn == fmt.Sprintf("arn:%s:sso:::instance/ssoins-%x", core.Partition(c.Region), sum[:8]) {
			return nil
		}
		id := arn[strings.LastIndex(arn, "/")+1:]
		return c.Err("AccessDeniedException", "User: arn:%s:iam::%s:root is not authorized to perform: sso:CreateApplication on resource: arn:aws:sso::*:application/%s/* because no resource-based policy allows the sso:CreateApplication action",
			core.Partition(c.Region), c.Account, id)
	})
	Override("transfer", "DescribeWebAppCustomization", func(c *Call) (map[string]any, error) {
		r := c.Get("WebApp", str(c.In["WebAppId"]))
		cu := trCustomization(r)
		if cu == nil {
			return nil, trNoCustomization(c)
		}
		out := map[string]any{"Arn": r.ARN, "WebAppId": r.IDs["WebAppId"]}
		for k, v := range cu {
			out[k] = v
		}
		return map[string]any{"WebAppCustomization": out}, nil
	})
	Override("transfer", "UpdateWebAppCustomization", func(c *Call) (map[string]any, error) {
		r := c.Get("WebApp", str(c.In["WebAppId"]))
		cu := trCustomization(r)
		if cu == nil {
			cu = map[string]any{}
		}
		for _, k := range []string{"Title", "LogoFile", "FaviconFile"} {
			if v, ok := c.In[k]; ok {
				cu[k] = v
			}
		}
		r.Data["_customization"] = cu
		c.Put(r)
		return map[string]any{"WebAppId": r.IDs["WebAppId"]}, nil
	})
	Override("transfer", "DeleteWebAppCustomization", func(c *Call) (map[string]any, error) {
		r := c.Get("WebApp", str(c.In["WebAppId"]))
		if trCustomization(r) == nil {
			return nil, trNoCustomization(c)
		}
		delete(r.Data, "_customization")
		c.Put(r)
		return map[string]any{}, nil
	})
}
