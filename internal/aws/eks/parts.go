package eks

import (
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// createNodegroup checks the request of a node group and sets its scaling.
func (s *Service) createNodegroup(c *core.Ctx, cl *cluster, in doc) error {
	if err := passRole(c, str(in["nodeRole"])); err != nil {
		return err
	}
	if len(list(in["subnets"])) == 0 {
		return invalid("Subnets are required")
	}
	if d, ok := in["diskSize"].(float64); ok && d <= 0 {
		return invalid("diskSize must be > 0")
	}
	sc := child(in, "scalingConfig")
	def(sc, "minSize", float64(1))
	def(sc, "maxSize", float64(2))
	def(sc, "desiredSize", sc["minSize"])
	lo, hi, want := num(sc["minSize"]), num(sc["maxSize"]), num(sc["desiredSize"])
	switch {
	case want > hi:
		return invalid("desiredSize can't be greater than maxSize")
	case lo > want:
		return invalid("minSize can't be greater than desiredSize")
	}
	return nil
}

// checkScaling is the check of an update to a node group's scaling.
func checkScaling(sc doc) error {
	lo, hi, want := num(sc["minSize"]), num(sc["maxSize"]), num(sc["desiredSize"])
	switch {
	case want > hi:
		return invalid("desired capacity %d can't be greater than max size %d", want, hi)
	case lo > want:
		return invalid("Minimum capacity %d can't be greater than desired size %d", lo, want)
	}
	return nil
}

func num(v any) int { f, _ := v.(float64); return int(f) }

var accessTypes = map[string]bool{"STANDARD": true, "FARGATE_LINUX": true, "EC2_LINUX": true, "EC2_WINDOWS": true,
	"EC2": true, "HYBRID_LINUX": true, "HYPERPOD_LINUX": true}

// createAccessEntry checks an access entry's request and sets its defaults.
func createAccessEntry(cl *cluster, id string, in doc) error {
	_, _, _, p, ok := core.ParseARN(id)
	if typ, _, _ := strings.Cut(p, "/"); !ok || typ != "role" && typ != "user" {
		return invalid("The specified principalArn is invalid: %s", id)
	}
	if err := needAPIAuth(cl); err != nil {
		return err
	}
	typ := str(in["type"])
	if typ != "" && !accessTypes[typ] {
		return invalid("The specified type %s is invalid.", typ)
	}
	def(in, "type", "STANDARD")
	switch typ = str(in["type"]); typ {
	case "EC2_LINUX", "EC2_WINDOWS":
		if in["username"] != nil {
			return invalid("The specified username is invalid: setting username is not allowed when the type is %q.", typ)
		}
		in["username"] = "system:node:{{EC2PrivateDNSName}}"
		groups := "system:nodes"
		if typ == "EC2_WINDOWS" {
			groups = "eks:kube-proxy-windows"
		}
		in["kubernetesGroups"] = []any{groups}
		if typ == "EC2_WINDOWS" {
			in["kubernetesGroups"] = []any{"system:nodes", groups}
		}
	case "STANDARD":
		def(in, "username", id)
		def(in, "kubernetesGroups", []any{})
	default:
		if in["username"] != nil || in["kubernetesGroups"] != nil {
			return invalid("The specified username is invalid: setting username is not allowed when the type is %q.", typ)
		}
	}
	return nil
}

// needAPIAuth fails on a cluster that only trusts the aws-auth ConfigMap.
func needAPIAuth(cl *cluster) error {
	if object(cl.Doc["accessConfig"])["authenticationMode"] == "CONFIG_MAP" {
		return core.Errorf(400, "InvalidRequestException", "The cluster's authentication mode must be set to one of [API, API_AND_CONFIG_MAP] to perform this operation.")
	}
	return nil
}
