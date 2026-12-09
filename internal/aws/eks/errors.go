package eks

import (
	"encoding/json"
	"net/http"

	"github.com/nrndev/pogi/internal/core"
)

// apiErr is an error that also names the resource it is about. EKS puts the
// names in the body of five of its exceptions (clusterName, addonName…).
type apiErr struct {
	e     *core.Error
	names map[string]string
}

func (e *apiErr) Error() string { return e.e.Error() }
func (e *apiErr) Unwrap() error { return e.e }

// fail builds an error about the cluster (or other resource) in names.
func fail(status int, code string, names map[string]string, format string, a ...any) error {
	return &apiErr{core.Errorf(status, code, format, a...), names}
}

// inCluster is fail with the cluster's name.
func inCluster(status int, code, cluster, format string, a ...any) error {
	return fail(status, code, map[string]string{"clusterName": cluster}, format, a...)
}

// withNames are the exceptions whose body lists the names.
var withNames = map[string]bool{"ResourceNotFoundException": true, "InvalidParameterException": true,
	"ResourceInUseException": true, "ClientException": true, "ServerException": true, "InvalidRequestException": true}

// writeError writes err the way EKS does: the five names (null when not
// given) and the message, with the code in x-amzn-errortype.
func writeError(w http.ResponseWriter, c *core.Ctx, err error) {
	e := core.AsError(err)
	body := map[string]any{"message": e.Msg}
	if withNames[e.Code] {
		for _, k := range []string{"clusterName", "nodegroupName", "fargateProfileName", "addonName", "subscriptionId"} {
			body[k] = nil
		}
		if a, ok := err.(*apiErr); ok {
			for k, v := range a.names {
				body[k] = v
			}
		}
	}
	c.ErrCode = e.Code
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Amzn-ErrorType", e.Code)
	w.Header().Set("x-amzn-RequestId", c.RequestID)
	w.WriteHeader(e.Status)
	json.NewEncoder(w).Encode(body)
}
