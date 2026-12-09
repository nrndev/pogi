package generic

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// EMR Studios and their session mappings, notebook executions, interactive sessions and persistent app
// UIs, the security configurations, and the release catalog. Nothing runs: a notebook execution and a
// session only change state.

const emrEditors = "AWSEditors"

func emrStudioMissing() error { return emrEditorsf(emrEditors, "Studio does not exist.") }

func emrFindStudio(c *Call, id string) (*Resource, error) {
	if r := c.Get("Studio", id); r != nil {
		return r, nil
	}
	return nil, emrStudioMissing()
}

func emrStudioOut(r *Resource) map[string]any {
	out := map[string]any{"StudioId": r.ID, "StudioArn": r.ARN, "CreationTime": r.Created.Format(timeFmt), "Url": r.Data["_url"], "Tags": []any{}}
	for _, k := range []string{"Name", "Description", "AuthMode", "VpcId", "SubnetIds", "ServiceRole", "UserRole", "WorkspaceSecurityGroupId",
		"EngineSecurityGroupId", "DefaultS3Location", "IdpAuthUrl", "IdpRelayStateParameterName", "IdcInstanceArn", "TrustedIdentityPropagationEnabled",
		"IdcUserAssignment", "EncryptionKeyArn"} {
		if v := r.Data[k]; v != nil {
			out[k] = v
		}
	}
	if len(r.Tags) > 0 {
		var ts []any
		for _, k := range core.SortedKeys(r.Tags) {
			ts = append(ts, map[string]any{"Key": k, "Value": r.Tags[k]})
		}
		out["Tags"] = ts
	}
	return out
}

func emrMappings(r *Resource) []any { return asList(r.Data["_maps"]) }

// emrIdentity is the key of a mapping: the identity type and its id or name.
func emrIdentity(in map[string]any) (typ, id, name string) {
	return str(in["IdentityType"]), str(in["IdentityId"]), str(in["IdentityName"])
}

func emrFindMapping(r *Resource, in map[string]any) map[string]any {
	typ, id, name := emrIdentity(in)
	for _, m := range emrMappings(r) {
		mm := mapOf(m)
		if mm["IdentityType"] == typ && (id != "" && mm["IdentityId"] == id || name != "" && mm["IdentityName"] == name) {
			return mm
		}
	}
	// A mapping made by name has no id (pogi cannot ask the identity store which it is): the first lookup by
	// id of a name-only mapping of the type adopts that id. ponytail: wrong when several are name-only.
	if id != "" {
		var only []map[string]any
		for _, m := range emrMappings(r) {
			if mm := mapOf(m); mm["IdentityType"] == typ && mm["IdentityId"] == nil && mm["IdentityName"] != nil {
				only = append(only, mm)
			}
		}
		if len(only) == 1 {
			only[0]["IdentityId"] = id
			return only[0]
		}
	}
	return nil
}

func emrCheckIdentityType(t string) error {
	if t != "USER" && t != "GROUP" {
		return emrEditorsf(emrEditors, "IdentityType is not valid.")
	}
	return nil
}

func emrPolicyOK(arn string) error {
	if !strings.HasPrefix(arn, "arn:") || strings.Count(arn, ":") < 5 {
		return emrEditorsf(emrEditors, "SessionPolicyArn is malformed.")
	}
	return nil
}

var emrVpcID = regexp.MustCompile(`^vpc-([0-9a-f]{8}|[0-9a-f]{17})$`)

// emrRoleHasPolicy says whether a role has any policy, attached or inline: a role with none cannot reach
// the studio's S3 location. ponytail: any policy counts, the policies are not read for S3 access.
func emrRoleHasPolicy(c *Call, role string) bool {
	name := role[strings.LastIndex(role, "/")+1:]
	for _, act := range []string{"ListAttachedRolePolicies", "ListRolePolicies"} {
		st, body := emrForm(c, "iam", url.Values{"Action": {act}, "RoleName": {name}})
		if st == 0 || strings.Contains(body, "<member>") {
			return true
		}
	}
	return false
}

func init() {
	Override("emr", "CreateStudio", func(c *Call) (map[string]any, error) {
		in := c.In
		if str(in["AuthMode"]) == "SSO" && str(in["UserRole"]) == "" {
			return nil, emrVal("UserRole is required to create a studio with SSO auth-mode.")
		}
		vpc, role := str(in["VpcId"]), str(in["ServiceRole"])
		if vpc != "" && !emrVpcID.MatchString(vpc) {
			return nil, emrEditorsf(emrEditors, "VpcId is not valid.")
		}
		trusts, known, found := emrRoleLookup(c, role)
		if role != "" && known && !found {
			return nil, emrEditorsf(emrEditors, "This entity does not have permissions to assume role '%s'", role)
		}
		if role != "" && known && trusts && !emrRoleHasPolicy(c, role) {
			return nil, emrEditorsf(emrEditors, "'ServiceRole' does not have permission to access the 'S3 Location' or associated KMS key(s). Review the policies for the service role and the resource policies for the S3 location and KMS key(s) to ensure that permission is granted.")
		}
		if vpc != "" {
			if st, _ := emrForm(c, "ec2", url.Values{"Action": {"DescribeVpcs"}, "VpcId.1": {vpc}}); st >= 300 {
				return nil, emrEditorsf(emrEditors, "VpcId is not valid.")
			}
		}
		if role != "" && known && !trusts {
			return nil, emrEditorsf(emrEditors, "This entity does not have permissions to assume role '%s'", role)
		}
		id := "es-" + core.RandString(25, core.UpperNum)
		now := c.now()
		data := map[string]any{"_url": "https://" + strings.ToLower(id) + ".emrstudio-prod." + c.Region + ".amazonaws.com", "_maps": []any{}}
		for k, v := range in {
			if k != "Tags" {
				data[k] = v
			}
		}
		r := &Resource{Type: "Studio", Key: id, ID: id, ARN: c.arnOf("studio/"+id, nil), Account: c.Account, Region: c.Region, Data: data, Tags: tagMap(in["Tags"]), Created: now, Updated: now}
		if len(r.Tags) == 0 {
			r.Tags = nil
		}
		c.Put(r)
		return map[string]any{"StudioId": id, "Url": data["_url"]}, nil
	})
	Override("emr", "DescribeStudio", func(c *Call) (map[string]any, error) {
		r, err := emrFindStudio(c, str(c.In["StudioId"]))
		if err != nil {
			return nil, err
		}
		return map[string]any{"Studio": emrStudioOut(r)}, nil
	})
	Override("emr", "ListStudios", func(c *Call) (map[string]any, error) {
		rs := c.List("Studio")
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Created.Before(rs[j].Created) })
		var out []any
		for _, r := range rs {
			if v := str(c.In["VpcId"]); v != "" && r.Data["VpcId"] != v {
				continue
			}
			o := emrStudioOut(r)
			s := map[string]any{"StudioId": r.ID, "CreationTime": o["CreationTime"], "Url": o["Url"]}
			for _, k := range []string{"Name", "Description", "AuthMode", "VpcId"} {
				if o[k] != nil {
					s[k] = o[k]
				}
			}
			out = append(out, s)
		}
		page, next, ok := emrPage(c.Op, out, str(c.In["Marker"]), 50)
		if !ok {
			return nil, emrReq("MalformedMarker", "Marker '%s' is not valid.", str(c.In["Marker"]))
		}
		res := map[string]any{"Studios": orEmpty(page)}
		if next != "" {
			res["Marker"] = next
		}
		return res, nil
	})
	Override("emr", "UpdateStudio", func(c *Call) (map[string]any, error) {
		r, err := emrFindStudio(c, str(c.In["StudioId"]))
		if err != nil {
			return nil, err
		}
		for _, k := range []string{"Name", "Description", "SubnetIds", "DefaultS3Location", "EncryptionKeyArn"} {
			if v, ok := c.In[k]; ok {
				r.Data[k] = v
			}
		}
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("emr", "DeleteStudio", func(c *Call) (map[string]any, error) {
		r, err := emrFindStudio(c, str(c.In["StudioId"]))
		if err != nil {
			return nil, err
		}
		c.Svc.Delete(c.Account, c.Region, "Studio", r.Key)
		return map[string]any{}, nil
	})
	Override("emr", "CreateStudioSessionMapping", func(c *Call) (map[string]any, error) {
		r, err := emrFindStudio(c, str(c.In["StudioId"]))
		if err != nil {
			return nil, err
		}
		typ, id, name := emrIdentity(c.In)
		if (id == "") == (name == "") {
			return nil, emrEditorsf(emrEditors, "Either IdentityName or IdentityId must be specified and only one of them must be specified.")
		}
		if err := emrCheckIdentityType(typ); err != nil {
			return nil, err
		}
		if err := emrPolicyOK(str(c.In["SessionPolicyArn"])); err != nil {
			return nil, err
		}
		if emrFindMapping(r, c.In) != nil {
			return nil, emrEditorsf(emrEditors, "Studio session mapping already exists.")
		}
		now := c.now().Format(timeFmt)
		m := map[string]any{"StudioId": r.ID, "IdentityType": typ, "SessionPolicyArn": c.In["SessionPolicyArn"], "CreationTime": now, "LastModifiedTime": now}
		if id != "" {
			m["IdentityId"] = id
		}
		if name != "" {
			m["IdentityName"] = name
		}
		r.Data["_maps"] = append(emrMappings(r), m)
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("emr", "GetStudioSessionMapping", func(c *Call) (map[string]any, error) {
		r, err := emrFindStudio(c, str(c.In["StudioId"]))
		if err != nil {
			return nil, err
		}
		if err := emrCheckIdentityType(str(c.In["IdentityType"])); err != nil {
			return nil, err
		}
		m := emrFindMapping(r, c.In)
		if m == nil {
			return nil, emrEditorsf(emrEditors, "Studio session mapping does not exist.")
		}
		return map[string]any{"SessionMapping": m}, nil
	})
	Override("emr", "UpdateStudioSessionMapping", func(c *Call) (map[string]any, error) {
		r, err := emrFindStudio(c, str(c.In["StudioId"]))
		if err != nil {
			return nil, err
		}
		if err := emrCheckIdentityType(str(c.In["IdentityType"])); err != nil {
			return nil, err
		}
		if err := emrPolicyOK(str(c.In["SessionPolicyArn"])); err != nil {
			return nil, err
		}
		m := emrFindMapping(r, c.In)
		if m == nil {
			// the identity exists under the other type: its id is not valid for this one
			other := map[string]any{"IdentityType": map[string]string{"USER": "GROUP", "GROUP": "USER"}[str(c.In["IdentityType"])], "IdentityId": c.In["IdentityId"], "IdentityName": c.In["IdentityName"]}
			if emrFindMapping(r, other) != nil {
				return nil, emrEditorsf(emrEditors, "IdentityId is invalid.")
			}
			return nil, emrEditorsf(emrEditors, "Studio session mapping does not exist.")
		}
		m["SessionPolicyArn"] = c.In["SessionPolicyArn"]
		m["LastModifiedTime"] = c.now().Format(timeFmt)
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("emr", "DeleteStudioSessionMapping", func(c *Call) (map[string]any, error) {
		r, err := emrFindStudio(c, str(c.In["StudioId"]))
		if err != nil {
			return nil, err
		}
		if err := emrCheckIdentityType(str(c.In["IdentityType"])); err != nil {
			return nil, err
		}
		m := emrFindMapping(r, c.In)
		if m == nil {
			return nil, emrEditorsf(emrEditors, "Studio session mapping does not exist.")
		}
		r.Data["_maps"] = slices.DeleteFunc(slices.Clone(emrMappings(r)), func(x any) bool {
			xm := mapOf(x)
			return xm["IdentityType"] == m["IdentityType"] && xm["IdentityId"] == m["IdentityId"] && xm["IdentityName"] == m["IdentityName"]
		})
		c.Put(r)
		return map[string]any{}, nil
	})
	Override("emr", "ListStudioSessionMappings", func(c *Call) (map[string]any, error) {
		r, err := emrFindStudio(c, str(c.In["StudioId"]))
		if err != nil {
			return nil, err
		}
		t := str(c.In["IdentityType"])
		if t != "" {
			if err := emrCheckIdentityType(t); err != nil {
				return nil, err
			}
		}
		var out []any
		for _, m := range emrMappings(r) {
			if t == "" || mapOf(m)["IdentityType"] == t {
				out = append(out, m)
			}
		}
		page, next, ok := emrPage(c.Op, out, str(c.In["Marker"]), 50)
		if !ok {
			return nil, emrReq("MalformedMarker", "Marker '%s' is not valid.", str(c.In["Marker"]))
		}
		res := map[string]any{"SessionMappings": orEmpty(page)}
		if next != "" {
			res["Marker"] = next
		}
		return res, nil
	})

	// ---- security configurations
	Override("emr", "CreateSecurityConfiguration", func(c *Call) (map[string]any, error) {
		name, doc := str(c.In["Name"]), str(c.In["SecurityConfiguration"])
		if !json.Valid([]byte(doc)) || !strings.HasPrefix(strings.TrimSpace(doc), "{") {
			return nil, emrReq("INVALID_SECURITY_CONFIGURATION", "Invalid security configuration; Malformed Json string.")
		}
		if err := emrCheckSecConf(doc); err != nil {
			return nil, err
		}
		if r := c.Get("SecurityConfiguration", name); r != nil {
			if r.Data["SecurityConfiguration"] != doc {
				return nil, core.Errorf(400, "InvalidRequestException", "SecurityConfiguration with name '%s' already exists.", name)
			}
			return map[string]any{"Name": name, "CreationDateTime": r.Created.Format(timeFmt)}, nil
		}
		now := c.now()
		c.Put(&Resource{Type: "SecurityConfiguration", Key: name, ID: name, Name: name, Account: c.Account, Region: c.Region, Created: now, Updated: now,
			Data: map[string]any{"SecurityConfiguration": doc}})
		return map[string]any{"Name": name, "CreationDateTime": now.Format(timeFmt)}, nil
	})
	secMissing := func(name string) error {
		return emrReq("ResourceNotFound", "Security configuration with name \"%s\" does not exist.", name)
	}
	Override("emr", "DescribeSecurityConfiguration", func(c *Call) (map[string]any, error) {
		r := c.Get("SecurityConfiguration", str(c.In["Name"]))
		if r == nil {
			return nil, secMissing(str(c.In["Name"]))
		}
		return map[string]any{"Name": r.Name, "SecurityConfiguration": r.Data["SecurityConfiguration"], "CreationDateTime": r.Created.Format(timeFmt)}, nil
	})
	Override("emr", "DeleteSecurityConfiguration", func(c *Call) (map[string]any, error) {
		r := c.Get("SecurityConfiguration", str(c.In["Name"]))
		if r == nil {
			return nil, secMissing(str(c.In["Name"]))
		}
		c.Svc.Delete(c.Account, c.Region, "SecurityConfiguration", r.Key)
		return map[string]any{}, nil
	})
	Override("emr", "ListSecurityConfigurations", func(c *Call) (map[string]any, error) {
		rs := c.List("SecurityConfiguration")
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Created.Before(rs[j].Created) })
		var out []any
		for _, r := range rs {
			out = append(out, map[string]any{"Name": r.Name, "CreationDateTime": r.Created.Format(timeFmt)})
		}
		page, next, ok := emrPage(c.Op, out, str(c.In["Marker"]), 50)
		if !ok {
			return nil, emrReq("MalformedMarker", "Marker '%s' is not valid.", str(c.In["Marker"]))
		}
		res := map[string]any{"SecurityConfigurations": orEmpty(page)}
		if next != "" {
			res["Marker"] = next
		}
		return res, nil
	})
}

// emrCheckSecConf checks the S3 encryption mode of a security configuration: a known mode, and a KMS key
// for the KMS modes.
func emrCheckSecConf(doc string) error {
	var v map[string]any
	if json.Unmarshal([]byte(doc), &v) != nil {
		return nil
	}
	s3 := mapOf(mapOf(mapOf(v["EncryptionConfiguration"])["AtRestEncryptionConfiguration"])["S3EncryptionConfiguration"])
	mode := str(s3["EncryptionMode"])
	if mode == "" {
		return nil
	}
	if !slices.Contains([]string{"SSE-S3", "SSE-KMS", "CSE-KMS", "CSE-Custom"}, mode) {
		return emrReq("INVALID_SECURITY_CONFIGURATION", "Invalid security configuration; instance value (%s) is not allowed; allowed values: [SSE-S3, SSE-KMS, CSE-KMS, CSE-Custom].", mode)
	}
	if (mode == "SSE-KMS" || mode == "CSE-KMS") && str(s3["AwsKmsKey"]) == "" {
		return emrReq("INVALID_SECURITY_CONFIGURATION", "Invalid security configuration; AwsKmsKey are required for 'SSE-KMS' or 'CSE-KMS' EncryptionMode.")
	}
	return nil
}
