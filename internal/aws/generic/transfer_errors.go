package generic

import (
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Transfer Family's errors the way AWS words them: a missing resource is "Unknown <thing>" with the
// Resource and ResourceType members; a bad input is a ValidationException; a duplicate is a
// ResourceExistsException.

// trThing says what a not-found error names for an operation: the resource type AWS reports, the
// input member that holds its id and the message.
type trThing struct{ typ, field, msg string }

func trThingOf(op string) trThing {
	has := func(s string) bool { return strings.Contains(op, s) }
	switch {
	case has("WebApp"):
		return trThing{"WebApp", "WebAppId", "Unknown WebApp"}
	case has("SshPublicKey"):
		return trThing{"SshPublicKey", "SshPublicKeyId", "Unknown public key ID"}
	case has("HostKey"):
		return trThing{"HostKey", "HostKeyId", "Unknown host key"}
	case has("Access"):
		return trThing{"Access", "ExternalId", "Unknown access"}
	case has("User"):
		return trThing{"User", "UserName", "Unknown user"}
	case has("Agreement"):
		return trThing{"Agreement", "AgreementId", "Unknown agreement"}
	case has("Connector"), has("StartFileTransfer"), has("StartRemote"), has("StartDirectoryListing"), has("FileTransferResults"), op == "TestConnection":
		return trThing{"Connector", "ConnectorId", "Unknown connector"}
	case has("Certificate"):
		return trThing{"Certificate", "CertificateId", "Unknown certificate"}
	case has("Profile"):
		return trThing{"Profile", "ProfileId", "Unknown profile"}
	case has("Execution"), op == "SendWorkflowStepState":
		return trThing{"Execution", "ExecutionId", "Unknown execution"}
	case has("Workflow"):
		return trThing{"Workflow", "WorkflowId", "Unknown workflow"}
	case has("SecurityPolicy"):
		return trThing{"SecurityPolicy", "SecurityPolicyName", "Unknown SecurityPolicy"}
	}
	return trThing{"Server", "ServerId", "Unknown server"}
}

// trNotFound is the ResourceNotFoundException of AWS: Message, Resource and ResourceType.
func trNotFound(typ, id, msg string) error {
	return &core.ErrorWith{E: core.Errorf(http.StatusBadRequest, "ResourceNotFoundException", "%s", msg),
		Extra: map[string]any{"Resource": id, "ResourceType": typ}}
}

// trServerOps are the operations that name a server and fail, as AWS does, when it is not there.
var trServerOps = []string{"CreateAccess", "UpdateAccess", "DeleteAccess", "DescribeAccess", "ListAccesses",
	"CreateAgreement", "ListAgreements",
	"CreateUser", "UpdateUser", "DeleteUser", "DescribeUser", "ListUsers",
	"ImportSshPublicKey", "DeleteSshPublicKey", "ImportHostKey", "UpdateHostKey", "DeleteHostKey", "DescribeHostKey", "ListHostKeys",
	"DescribeServer", "DeleteServer", "UpdateServer", "StartServer", "StopServer", "TestIdentityProvider"}

var trValidation = regexp.MustCompile(`^\d+ validation errors? detected`)

func init() {
	for _, op := range trServerOps {
		Check("transfer", op, func(c *Call) error {
			if id := str(c.In["ServerId"]); id != "" && c.Get("Server", id) == nil {
				return trNotFound("Server", id, "Unknown server")
			}
			return nil
		})
	}
	OnError("transfer", func(c *Call, err error) error {
		var x *core.ErrorWith
		if errors.As(err, &x) {
			return err
		}
		e := core.AsError(err)
		switch {
		case e.Code == "InvalidRequestException" && trValidation.MatchString(e.Msg):
			return core.Errorf(e.Status, "ValidationException", "%s", e.Msg)
		case e.Code == "InvalidRequestException" && strings.HasPrefix(e.Msg, "Invalid NextToken"):
			return c.Err("InvalidNextTokenException", "Invalid nextToken")
		case e.Code == "ResourceNotFoundException":
			th := trThingOf(c.Op)
			if id := str(c.In["ServerId"]); id != "" && c.Get("Server", id) == nil && !strings.Contains(c.Op, "Agreement") {
				th = trThingOf("Server") // an agreement of a deleted server is told apart: it is "Unknown agreement"
			}
			id := str(c.In[th.field])
			if th.typ == "Server" || id == "" {
				id = str(c.In["ServerId"])
			}
			if arn := str(c.In["Arn"]); arn != "" {
				id = arn[strings.LastIndex(arn, "/")+1:]
			}
			return trNotFound(th.typ, id, th.msg)
		case e.Code == "ConflictException" && (strings.HasPrefix(c.Op, "Create") || strings.HasPrefix(c.Op, "Import")):
			msg := map[string]string{"ImportSshPublicKey": "Public key already exists", "ImportHostKey": "Host key already exists", "CreateUser": "User already exists"}[c.Op]
			if msg == "" {
				msg = trThingOf(c.Op).typ + " already exists"
			}
			return core.Errorf(e.Status, "ResourceExistsException", "%s", msg)
		}
		return err
	})
}
