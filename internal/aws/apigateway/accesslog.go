package apigateway

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// logWriter notes the status and size of an answer, for the access log.
type logWriter struct {
	http.ResponseWriter
	status, n int
}

func (l *logWriter) WriteHeader(code int) {
	if l.status == 0 {
		l.status = code
	}
	l.ResponseWriter.WriteHeader(code)
}

func (l *logWriter) Write(b []byte) (int, error) {
	if l.status == 0 {
		l.status = http.StatusOK
	}
	n, err := l.ResponseWriter.Write(b)
	l.n += n
	return n, err
}

func (l *logWriter) Flush() {
	if f, ok := l.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (l *logWriter) Unwrap() http.ResponseWriter { return l.ResponseWriter }

var logVar = regexp.MustCompile(`\$\{?context\.([A-Za-z0-9_.]+)\}?`)

// accessLogLine fills a stage's access log format with this call's $context values; what it does not know is "-".
func (x *call) accessLogLine(format string, l *logWriter, start time.Time, err error) string {
	return logVar.ReplaceAllStringFunc(format, func(m string) string {
		k := logVar.FindStringSubmatch(m)[1]
		var v string
		switch k {
		case "status":
			v = strconv.Itoa(l.status)
		case "responseLength":
			v = strconv.Itoa(l.n)
		case "responseLatency":
			v = strconv.FormatInt(time.Since(start).Milliseconds(), 10)
		case "requestTime":
			v = start.UTC().Format("02/Jan/2006:15:04:05 -0700")
		case "requestTimeEpoch":
			v = strconv.FormatInt(start.UnixMilli(), 10)
		case "error.message", "error.responseType":
			if err != nil {
				e := core.AsError(err)
				v = e.Msg
				if k == "error.responseType" {
					v = gwType(x, e)
				}
			}
		default:
			v = x.context(k)
		}
		return cmpDash(v)
	})
}

func cmpDash(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

// logAccess writes the access log line of a finished call to the stage's log group, as execute-api does.
// The group must exist; a destination that does not name one gets nothing.
func (s *Service) logAccess(x *call, al *AccessLog, l *logWriter, start time.Time, err error) {
	_, group, ok := strings.Cut(al.DestinationArn, ":log-group:")
	if !ok {
		return
	}
	group = strings.TrimSuffix(group, ":*")
	stream := x.apiID + "_" + x.stage
	s.hub.Call(x.account, x.region, "Logs_20140328", "CreateLogStream", map[string]string{"logGroupName": group, "logStreamName": stream}, nil) // exists after the first call
	if e := s.hub.Call(x.account, x.region, "Logs_20140328", "PutLogEvents", map[string]any{"logGroupName": group, "logStreamName": stream,
		"logEvents": []map[string]any{{"timestamp": start.UnixMilli(), "message": x.accessLogLine(al.Format, l, start, err)}}}, nil); e != nil {
		s.hub.Log.Warn("api gateway: access log not written", "group", group, "err", e)
	}
}
