package generic

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// trStartDelay is how long a server that was started stays STARTING, as a real one does for a moment.
const trStartDelay = 1500 * time.Millisecond

// trSettle moves a STARTING server to ONLINE once its time is up.
func trSettle(c *Call, id string) {
	r := c.Get("Server", id)
	if r == nil || r.Data["State"] != "STARTING" {
		return
	}
	if at, _ := r.Data["_readyAt"].(float64); time.Now().UnixMilli() >= int64(at) {
		r.Data["State"] = "ONLINE"
		delete(r.Data, "_readyAt")
		c.Put(r)
	}
}

// trProtocolDetails fills the defaults AWS shows under the ones the caller gave.
func trProtocolDetails(data map[string]any) map[string]any {
	pd := map[string]any{"PassiveIp": "AUTO", "SetStatOption": "DEFAULT", "TlsSessionResumptionMode": "ENFORCED"}
	if slices.Contains(s2Names(data["Protocols"]), "SFTP") {
		pd["ProxyConfig"] = map[string]any{"SftpMode": "NONE"}
		pd["SftpPorts"] = []any{map[string]any{"CommunicationMode": "SERVER_TALK_FIRST", "SftpPort": float64(22)}}
	}
	maps.Copy(pd, s2Map(data["ProtocolDetails"]))
	return pd
}

// trCheckServer refuses a CreateServer that AWS refuses.
func trCheckServer(c *Call) error {
	idp := str(c.In["IdentityProviderType"])
	if idp == "" {
		idp = "SERVICE_MANAGED"
	}
	protocols := s2Names(c.In["Protocols"])
	if idp == "SERVICE_MANAGED" && (slices.Contains(protocols, "FTP") || slices.Contains(protocols, "FTPS")) {
		return c.Invalid("FTP and FTPS protocols unsupported for IdentityProviderType SERVICE_MANAGED")
	}
	if str(c.In["EndpointType"]) == "VPC" && c.In["EndpointDetails"] == nil {
		return c.Invalid("EndpointDetails required for VPC")
	}
	if strings.HasPrefix(idp, "API_GATEWAY") || idp == "AWS_LAMBDA" || idp == "AWS_DIRECTORY_SERVICE" {
		if c.In["IdentityProviderDetails"] == nil {
			return c.Invalid("IdentityProviderDetails required for IdentityProviderType: %s", idp)
		}
	}
	return trCheckLoggingRole(c)
}

func trCheckLoggingRole(c *Call) error {
	if role := str(c.In["LoggingRole"]); role != "" && !strings.HasPrefix(role, "arn:") {
		return c.Invalid("Invalid LoggingRole ARN")
	}
	return nil
}

// trCheckUpdateServer: the IP address type of a server that is running cannot change.
func trCheckUpdateServer(c *Call) error {
	if err := trCheckLoggingRole(c); err != nil {
		return err
	}
	if ip := str(c.In["IpAddressType"]); ip != "" {
		trSettle(c, str(c.In["ServerId"]))
		r := c.Get("Server", str(c.In["ServerId"]))
		if r != nil && str(r.Data["State"]) != "OFFLINE" && ip != str(r.Data["IpAddressType"]) {
			return c.Invalid("Server must be OFFLINE to change IpAddressType")
		}
	}
	return nil
}

// trCheckDestinations: StructuredLogDestinations takes one ARN of 20 to 1600 characters.
func trCheckDestinations(c *Call) error {
	l := asList(c.In["StructuredLogDestinations"])
	if len(l) > 1 {
		return c.Err("ValidationException", "1 validation error detected: Value at 'structuredLogDestinations' failed to satisfy constraint: Member must have length less than or equal to 1")
	}
	for _, d := range l {
		if s := str(d); len(s) < 20 || len(s) > 1600 || !strings.HasPrefix(s, "arn:") {
			return c.Err("ValidationException", "1 validation error detected: Value at 'structuredLogDestinations' failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than or equal to 1600, Member must have length greater than or equal to 20, Member must satisfy regular expression pattern: arn:\\S+]")
		}
	}
	return nil
}

// trOnline says whether a server takes logins: it is ONLINE, or it is STARTING and its time is up.
func trOnline(r *Resource) bool {
	if r.Data["State"] == "STARTING" {
		at, _ := r.Data["_readyAt"].(float64)
		return time.Now().UnixMilli() >= int64(at)
	}
	return r.Data["State"] == "ONLINE"
}
