package generic

import (
	"fmt"
	"strings"
	"time"
)

func init() {
	const svc = "sagemaker"

	// A model package in a group is a numbered version of it: model-package/<group>/<n>.
	Override(svc, "CreateModelPackage", func(c *Call) (map[string]any, error) {
		group := str(c.In["ModelPackageGroupName"])
		if group == "" {
			return c.Default()
		}
		if i := strings.LastIndex(group, "/"); i >= 0 {
			group = group[i+1:]
		}
		g := c.Get("ModelPackageGroup", group)
		if g == nil {
			return nil, c.Err("ValidationException", "ModelPackageGroup %s does not exist.", g.arnOrName(c, group))
		}
		version := 1
		for _, p := range c.List("ModelPackage") {
			if str(p.Data["ModelPackageGroupName"]) == group {
				version++
			}
		}
		data, _, _ := takeTags(c.op.in, c.In)
		data["ModelPackageGroupName"], data["ModelPackageVersion"] = group, float64(version)
		if data["ModelPackageStatus"] == nil {
			data["ModelPackageStatus"] = "Completed"
		}
		if data["ModelApprovalStatus"] == nil {
			data["ModelApprovalStatus"] = "PendingManualApproval"
		}
		name := fmt.Sprintf("%s/%d", group, version)
		r := aiNewResource(c, "ModelPackage", name, smFmt(c, "arn:aws:sagemaker:{region}:{account}:model-package/")+name, data)
		_, add, _ := takeTags(c.op.in, c.In)
		applyTags(r, add, nil)
		c.Put(r)
		return map[string]any{"ModelPackageArn": r.ARN}, nil
	})
	Check(svc, "DeleteModelPackageGroup", func(c *Call) error {
		g := smGroup(c)
		if g == nil {
			return nil
		}
		for _, p := range c.List("ModelPackage") {
			if str(p.Data["ModelPackageGroupName"]) == g.Name {
				return c.Err("ValidationException", "Model Package Group %s cannot be deleted because it still contains Model Packages.", g.ARN)
			}
		}
		return nil
	})
	Override(svc, "BatchDescribeModelPackage", func(c *Call) (map[string]any, error) {
		sums, errs := map[string]any{}, map[string]any{}
		for _, a := range asList(c.In["ModelPackageArnList"]) {
			arn := str(a)
			var found *Resource
			for _, p := range c.List("ModelPackage") {
				if p.ARN == arn {
					found = p
				}
			}
			if found == nil {
				errs[arn] = map[string]any{"ErrorCode": "ValidationException", "ErrorResponse": fmt.Sprintf("ModelPackage %s does not exist.", arn)}
				continue
			}
			sums[arn] = map[string]any{"ModelPackageGroupName": found.Data["ModelPackageGroupName"], "ModelPackageVersion": found.Data["ModelPackageVersion"], "ModelPackageArn": arn,
				"ModelPackageDescription": found.Data["ModelPackageDescription"], "CreationTime": found.Created.Format(timeFmt), "InferenceSpecification": found.Data["InferenceSpecification"],
				"ModelPackageStatus": found.Data["ModelPackageStatus"], "ModelApprovalStatus": found.Data["ModelApprovalStatus"]}
		}
		return map[string]any{"ModelPackageSummaries": sums, "BatchDescribeModelPackageErrorMap": errs}, nil
	})

	// An export job writes the card out to the S3 path it was given.
	Override(svc, "CreateModelCardExportJob", func(c *Call) (map[string]any, error) {
		card := c.Get("ModelCard", str(c.In["ModelCardName"]))
		if card == nil {
			return nil, c.Err("ResourceNotFound", "Modelcard %s does not exist", smFmt(c, "{ModelCardName@model-card}"))
		}
		if v := aiNum(c.In["ModelCardVersion"]); v > 1 {
			return nil, c.Err("ResourceNotFound", "Modelcard %s does not exist", card.ARN)
		}
		name := str(c.In["ModelCardExportJobName"])
		arn := card.ARN + "/export-job/" + name
		for _, j := range c.List("ModelCardExportJob") {
			if j.ARN == arn {
				return nil, c.Exists("ModelCardExportJob %s already exists", name)
			}
		}
		out := aiAmap(c.In["OutputConfig"])
		path := strings.TrimSuffix(str(out["S3OutputPath"]), "/")
		bucket, prefix, _ := strings.Cut(strings.TrimPrefix(path, "s3://"), "/")
		key := strings.TrimPrefix(prefix+"/"+card.Name+"/"+name+".pdf", "/")
		// pogi writes the card's content as a small PDF (it does not lay out a report)
		body := []byte("%PDF-1.4\n% model card " + card.Name + "\n" + aiJsonBlob(card.Data["Content"]) + "\n%%EOF\n")
		if !aiS3Put(c, bucket, key, body, "application/pdf") {
			return nil, c.Err("ValidationException", "Unable to write to the S3 output path %s", path)
		}
		now := time.Now().UTC().Format(timeFmt)
		aiNewResource(c, "ModelCardExportJob", name, arn, map[string]any{"ModelCardExportJobName": name, "ModelCardName": card.Name, "ModelCardVersion": 1.0,
			"OutputConfig": c.In["OutputConfig"], "Status": "Completed", "ExportArtifacts": map[string]any{"S3ExportArtifacts": "s3://" + bucket + "/" + key}, "CreatedAt": now, "LastModifiedAt": now})
		return map[string]any{"ModelCardExportJobArn": arn}, nil
	})
}

func (r *Resource) arnOrName(c *Call, name string) string {
	if r != nil {
		return r.ARN
	}
	return smFmt(c, "arn:aws:sagemaker:{region}:{account}:model-package-group/") + name
}

// An image is CREATING, then CREATED (CREATE_FAILED when its role cannot be assumed by SageMaker). Asking
// for an image that is still being created answers with it; once it is created, that is a duplicate.
func init() {
	const svc = "sagemaker"
	Override(svc, "CreateImage", func(c *Call) (map[string]any, error) {
		if old := c.Get("Image", str(c.In["ImageName"])); old != nil {
			if old.Data["ImageStatus"] == "CREATING" && time.Since(old.Updated) < settleAfter {
				return map[string]any{"ImageArn": old.ARN}, nil
			}
		}
		if _, err := c.Default(); err != nil {
			return nil, err
		}
		r := c.Res
		r.Data["ImageStatus"] = "CREATING"
		c.Put(r)
		return map[string]any{"ImageArn": r.ARN}, nil
	})
	Override(svc, "DescribeImage", func(c *Call) (map[string]any, error) {
		out, err := c.Default()
		if err != nil {
			return nil, err
		}
		if r := c.Res; r.Data["ImageStatus"] == "CREATING" && time.Since(r.Updated) >= settleAfter {
			r.Data["ImageStatus"] = "CREATED"
			if role := str(r.Data["RoleArn"]); role != "" && !smRoleOK(c, role) {
				r.Data["ImageStatus"], r.Data["FailureReason"] = "CREATE_FAILED", "Unable to assume role with RoleArn "+role
			}
			r.Updated = time.Now().UTC()
			c.Put(r)
			return c.Fill(r), nil
		}
		return out, nil
	})

	version := func(c *Call, name string, n int) *Resource {
		for _, v := range c.List("ImageVersion") {
			if v.Data["ImageName"] == name && aiNum(v.Data["Version"]) == float64(n) {
				return v
			}
		}
		return nil
	}
	Override(svc, "CreateImageVersion", func(c *Call) (map[string]any, error) {
		name := str(c.In["ImageName"])
		n := 1
		for version(c, name, n) != nil {
			n++
		}
		arn := smFmt(c, "arn:aws:sagemaker:{region}:{account}:image-version/") + name + "/" + fmt.Sprint(n)
		r := aiNewResource(c, "ImageVersion", fmt.Sprintf("%s/%d", name, n), arn, map[string]any{"ImageName": name, "Version": float64(n), "BaseImage": c.In["BaseImage"],
			"ImageVersionStatus": "CREATED", "ImageArn": smFmt(c, "{ImageName@image}"), "ImageVersionArn": arn, "Vendor": c.In["Vendor"], "Processor": c.In["Processor"],
			"Horovod": c.In["Horovod"], "ReleaseNotes": c.In["ReleaseNotes"], "JobType": c.In["JobType"], "MLFramework": c.In["MLFramework"], "ProgrammingLang": c.In["ProgrammingLang"]})
		r.IDs = map[string]string{"ImageName": name}
		c.Put(r)
		return map[string]any{"ImageVersionArn": arn}, nil
	})
	Override(svc, "DeleteImageVersion", func(c *Call) (map[string]any, error) {
		name := str(c.In["ImageName"])
		if c.Get("Image", name) == nil {
			return nil, smMiss["DeleteImage"].err(c)
		}
		n := int(aiNum(c.In["Version"]))
		if n == 0 {
			n = 1
		}
		v := version(c, name, n)
		if v == nil {
			return nil, c.Err("ResourceNotFound", "ImageVersion with ARN %s%s/%d does not exist", smFmt(c, "arn:aws:sagemaker:{region}:{account}:image-version/"), name, n)
		}
		c.Svc.Delete(c.Account, c.Region, "ImageVersion", v.Key)
		return map[string]any{}, nil
	})
}
