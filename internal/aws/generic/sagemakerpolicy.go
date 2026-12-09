package generic

import (
	"encoding/json"
	"strings"
	"time"
)

// A model package group's resource policy: one JSON document per group, kept byte for byte.

func smGroup(c *Call) *Resource {
	name := str(c.In["ModelPackageGroupName"])
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	return c.Get("ModelPackageGroup", name)
}

func init() {
	const svc = "sagemaker"
	Override(svc, "PutModelPackageGroupPolicy", func(c *Call) (map[string]any, error) {
		g := smGroup(c)
		if g == nil {
			return nil, c.Err("ValidationException", "Cannot find Model Package Group: %s", smFmt(c, "{ModelPackageGroupName@model-package-group}"))
		}
		doc := str(c.In["ResourcePolicy"])
		for _, r := range doc {
			if r > 127 {
				return nil, c.Err("ValidationException", "Invalid Policy: Policy string can only contain ASCII characters")
			}
		}
		var p map[string]any
		if json.Unmarshal([]byte(doc), &p) != nil || p == nil {
			return nil, c.Err("ValidationException", "Invalid Policy: This policy contains invalid Json")
		}
		for k := range p {
			if k != "Version" && k != "Id" && k != "Statement" {
				return nil, c.Err("ValidationException", "Invalid Policy: Unknown field %s", k)
			}
		}
		now := time.Now().UTC()
		c.Put(&Resource{Type: "ModelPackageGroupPolicy", Key: g.Name, Name: g.Name, Account: c.Account, Region: c.Svc.region(c.Region), Data: map[string]any{"ResourcePolicy": doc}, Created: now, Updated: now})
		return map[string]any{"ModelPackageGroupArn": g.ARN}, nil
	})
	Override(svc, "GetModelPackageGroupPolicy", func(c *Call) (map[string]any, error) {
		if g := smGroup(c); g != nil {
			if r := c.Get("ModelPackageGroupPolicy", g.Name); r != nil {
				return map[string]any{"ResourcePolicy": r.Data["ResourcePolicy"]}, nil
			}
		}
		return nil, smMiss["GetModelPackageGroupPolicy"].err(c)
	})
	Override(svc, "DeleteModelPackageGroupPolicy", func(c *Call) (map[string]any, error) {
		if g := smGroup(c); g != nil {
			c.Svc.Delete(c.Account, c.Region, "ModelPackageGroupPolicy", g.Name)
		}
		return map[string]any{}, nil
	})
}
