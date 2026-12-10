package core

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Handler is one RPC operation; decode fills the typed input from the wire.
type Handler func(c *Ctx, decode func(any) error) (any, error)

// H adapts a typed operation into a Handler.
func H[In any](fn func(*Ctx, *In) (any, error)) Handler {
	return func(c *Ctx, decode func(any) error) (any, error) {
		in := new(In)
		if err := decode(in); err != nil {
			if strings.Contains(err.Error(), "bad boolean") { // a Query service words a bad boolean this way (Neptune, ElastiCache)
				return nil, Errorf(400, "MalformedInput", "boolean must follow xsd1.1 definition")
			}
			return nil, Errorf(400, "SerializationException", "%s", PlainJSON(err))
		}
		return fn(c, in)
	}
}

// RPC serves an AWS RPC-style service over JSON 1.0/1.1 and Query, with one
// set of typed operations.
type RPC struct {
	JSONVersion string             // "1.0" or "1.1"
	XMLNS       string             // namespace for Query responses
	Ops         map[string]Handler // operation name → handler
	// QueryCodes maps a JSON error code to its legacy Query code
	// (awsQueryCompatible services such as SQS).
	QueryCodes map[string]string
	// NoXMLDecl leaves the <?xml ...?> line off Query responses (CloudWatch's start with the element).
	NoXMLDecl bool
}

// Wire formats an RPC request can arrive in.
const (
	wireJSON  = iota // awsJson1_0 / awsJson1_1
	wireQuery        // awsQuery
	wireCBOR         // smithy rpcv2Cbor
	wireXCBOR        // legacy CBOR of the Java SDK (Kinesis): X-Amz-Target + application/x-amz-cbor-1.1
)

// TargetOp is the operation of an X-Amz-Target header. It is what follows the last dot, so it also reads
// the long target some SDKs send to CloudTrail (com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.Op).
func TargetOp(target string) string {
	return target[strings.LastIndex(target, ".")+1:]
}

func (p *RPC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := C(r)
	body := Body(r)
	var op string
	var decode func(any) error
	wire := wireJSON
	switch {
	case strings.HasPrefix(r.Header.Get("Smithy-Protocol"), "rpc-v2-cbor"): // POST /service/{Service}/operation/{Op}
		wire, op = wireCBOR, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		decode = func(v any) error { return DecodeCBOR(body, v) }
	case r.Header.Get("X-Amz-Target") != "" && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded"):
		// A form body is a Query request, even if an SDK left an X-Amz-Target header on it.
		op = TargetOp(r.Header.Get("X-Amz-Target"))
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-amz-cbor") {
			wire = wireXCBOR
			decode = func(v any) error { return DecodeCBOR(body, v) }
			break
		}
		decode = func(v any) error {
			if len(body) == 0 {
				return nil
			}
			return json.Unmarshal(body, v)
		}
	default:
		wire = wireQuery
		op, decode = queryRequest(r, body)
	}
	c.Op = op
	// A body that was too large or stalled is answered first: whatever it left behind is not worth a
	// "does not implement" or a gzip error.
	if err := c.BodyErr(); err != nil {
		p.writeErr(w, c, wire, err)
		return
	}
	// The Go and Java SDKs gzip a large request (CloudWatch PutMetricData over 10 KB) and say so here.
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err == nil {
			body, err = io.ReadAll(zr)
		}
		if err != nil {
			p.writeErr(w, c, wireJSON, Errorf(400, "SerializationException", "the gzip request body is not valid: %v", err))
			return
		}
		if wire == wireQuery { // the form was inside the gzip
			op, decode = queryRequest(r, body)
			c.Op = op
		}
	}
	h := p.Ops[op]
	if h == nil {
		code := "UnknownOperationException"
		if wire == wireQuery {
			code = "InvalidAction"
		}
		p.writeErr(w, c, wire, Errorf(400, code, "pogi does not implement %s.%s yet", c.Service, op))
		return
	}
	if err := c.Intercept(); err != nil {
		p.writeErr(w, c, wire, err)
		return
	}
	out, err := h(c, decode)
	if err != nil {
		p.writeErr(w, c, wire, err)
		return
	}
	w.Header().Set("x-amzn-RequestId", c.RequestID)
	for k, v := range c.RespHeader {
		w.Header().Set(k, v)
	}
	switch wire {
	case wireQuery:
		w.Header().Set("Content-Type", "text/xml")
		resp := QueryResponse(op, p.XMLNS, c.RequestID, out)
		if p.NoXMLDecl {
			resp = bytes.TrimPrefix(resp, []byte(xmlDecl))
		}
		w.Write(resp)
	case wireCBOR, wireXCBOR:
		cborHeaders(w, wire)
		w.Write(EncodeCBOR(out))
	default:
		WriteJSON(w, c, p.JSONVersion, 200, out)
	}
}

func cborHeaders(w http.ResponseWriter, wire int) {
	if wire == wireXCBOR {
		w.Header().Set("Content-Type", "application/x-amz-cbor-1.1")
		return
	}
	w.Header().Set("Smithy-Protocol", "rpc-v2-cbor")
	w.Header().Set("Content-Type", "application/cbor")
}

func (p *RPC) writeErr(w http.ResponseWriter, c *Ctx, wire int, err error) {
	e := AsError(err)
	c.ErrCode = e.Code
	switch wire {
	case wireQuery:
		code := e.Code
		if qc, ok := p.QueryCodes[code]; ok {
			code, _, _ = strings.Cut(qc, ";")
		}
		writeQueryError(w, c, p.XMLNS, e.Status, code, e.Msg, !p.NoXMLDecl)
	case wireCBOR, wireXCBOR:
		cborHeaders(w, wire)
		if qc := p.queryError(e); qc != "" {
			w.Header().Set("x-amzn-query-error", qc)
		}
		w.Header().Set("x-amzn-RequestId", c.RequestID)
		w.Header().Set("X-Amzn-ErrorType", e.Code)
		w.WriteHeader(e.Status)
		w.Write(EncodeCBOR(map[string]string{"__type": e.Code, "message": e.Msg}))
	default:
		if qc := p.queryError(e); qc != "" {
			w.Header().Set("x-amzn-query-error", qc)
		}
		var x *ErrorWith
		if errors.As(err, &x) {
			writeJSONError(w, c, p.JSONVersion, e, JSONMessageKey(c.Service, e.Code), x.Extra)
			return
		}
		WriteJSONError(w, c, p.JSONVersion, e)
	}
}

// queryError is the x-amzn-query-error header of a JSON error: "<Query code>;<Sender or Receiver>". Only
// services that are awsQueryCompatible (QueryCodes is set) send it. A code with no entry in QueryCodes is
// its own Query code.
func (p *RPC) queryError(e *Error) string {
	if p.QueryCodes == nil {
		return ""
	}
	if qc, ok := p.QueryCodes[e.Code]; ok {
		return qc
	}
	if e.Status >= 500 {
		return e.Code + ";Receiver"
	}
	return e.Code + ";Sender"
}

// WriteJSON writes an AWS JSON protocol response.
func WriteJSON(w http.ResponseWriter, c *Ctx, version string, status int, out any) {
	if version == "" {
		version = "1.0"
	}
	w.Header().Set("Content-Type", "application/x-amz-json-"+version)
	w.Header().Set("x-amzn-RequestId", c.RequestID)
	w.WriteHeader(status)
	if out == nil {
		w.Write([]byte("{}"))
		return
	}
	json.NewEncoder(w).Encode(out)
}

// WriteJSONError writes an AWS JSON protocol error.
func WriteJSONError(w http.ResponseWriter, c *Ctx, version string, e *Error) {
	WriteJSONErrorKey(w, c, version, e, JSONMessageKey(c.Service, e.Code))
}

// WriteJSONErrorKey is WriteJSONError with the message under the member msgKey ("message" or "Message").
func WriteJSONErrorKey(w http.ResponseWriter, c *Ctx, version string, e *Error, msgKey string) {
	writeJSONError(w, c, version, e, msgKey, nil)
}

// WriteJSONErrorExtra is WriteJSONErrorKey with more members in the body.
func WriteJSONErrorExtra(w http.ResponseWriter, c *Ctx, version string, e *Error, msgKey string, extra map[string]any) {
	writeJSONError(w, c, version, e, msgKey, extra)
}

func writeJSONError(w http.ResponseWriter, c *Ctx, version string, e *Error, msgKey string, extra map[string]any) {
	c.ErrCode = e.Code
	w.Header().Set("X-Amzn-ErrorType", e.Code)
	body := map[string]any{"__type": e.Code, msgKey: e.Msg}
	if e.Msg == "" { // an error with no text has no message member at all
		delete(body, msgKey)
	}
	for k, v := range extra {
		body[k] = v
	}
	WriteJSON(w, c, version, e.Status, body)
}

// WriteQueryError writes an AWS Query protocol error.
func WriteQueryError(w http.ResponseWriter, c *Ctx, xmlns string, status int, code, msg string) {
	writeQueryError(w, c, xmlns, status, code, msg, true)
}

const xmlDecl = `<?xml version="1.0" encoding="UTF-8"?>` + "\n"

// queryRequest reads the operation and the typed decoder of a Query request: the form is the body plus
// the URL query.
func queryRequest(r *http.Request, body []byte) (string, func(any) error) {
	form, _ := url.ParseQuery(string(body))
	for k, v := range r.URL.Query() {
		if form.Get(k) == "" {
			form[k] = v
		}
	}
	return form.Get("Action"), func(v any) error { return DecodeQuery(form, v) }
}

func writeQueryError(w http.ResponseWriter, c *Ctx, xmlns string, status int, code, msg string, decl bool) {
	c.ErrCode = code
	kind := "Sender"
	if status >= 500 {
		kind = "Receiver"
	}
	w.Header().Set("Content-Type", "text/xml")
	w.Header().Set("x-amzn-RequestId", c.RequestID)
	w.WriteHeader(status)
	var b strings.Builder
	if decl {
		b.WriteString(xmlDecl)
	}
	b.WriteString(`<ErrorResponse xmlns="` + xmlns + `"><Error><Type>` + kind + `</Type>`)
	elem(&b, "Code", code)
	if msg != "" {
		elem(&b, "Message", msg)
	}
	b.WriteString(`</Error>`)
	elem(&b, "RequestId", c.RequestID)
	b.WriteString(`</ErrorResponse>`)
	w.Write([]byte(b.String()))
}

// RESTJSONError writes the error format of REST-JSON services (Lambda, API Gateway…).
func RESTJSONError(w http.ResponseWriter, c *Ctx, err error) {
	RESTJSONErrorAs(w, c, err, "application/json")
}

// RESTJSONErrorAs is RESTJSONError with another content-type (a few services answer x-amz-json-1.1).
func RESTJSONErrorAs(w http.ResponseWriter, c *Ctx, err error, contentType string) {
	e := AsError(err)
	c.ErrCode = e.Code
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Amzn-ErrorType", e.Code)
	w.Header().Set("x-amzn-RequestId", c.RequestID)
	w.WriteHeader(e.Status)
	kind := "User"
	if e.Status >= 500 {
		kind = "Service"
	}
	json.NewEncoder(w).Encode(map[string]string{"Type": kind, "message": e.Msg, "Message": e.Msg, "__type": e.Code})
}

// RESTJSONErrorExtra is RESTJSONErrorAs for an *ErrorWith: the error carries more members (X-Ray's
// ResourceNotFoundException names the resource), and an error with no text has no message member at all.
func RESTJSONErrorExtra(w http.ResponseWriter, c *Ctx, x *ErrorWith, contentType string) {
	e := x.E
	c.ErrCode = e.Code
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Amzn-ErrorType", e.Code)
	w.Header().Set("x-amzn-RequestId", c.RequestID)
	w.WriteHeader(e.Status)
	kind := "User"
	if e.Status >= 500 {
		kind = "Service"
	}
	body := map[string]any{"Type": kind, "__type": e.Code}
	if e.Msg != "" {
		body["message"], body["Message"] = e.Msg, e.Msg
	}
	for k, v := range x.Extra {
		body[k] = v
	}
	json.NewEncoder(w).Encode(body)
}

// RESTJSON writes a REST-JSON success response.
func RESTJSON(w http.ResponseWriter, c *Ctx, status int, out any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("x-amzn-RequestId", c.RequestID)
	w.WriteHeader(status)
	if out != nil {
		json.NewEncoder(w).Encode(out)
	}
}

// EventFrame is one message of the AWS event-stream encoding (Lambda response streams and others): prelude,
// headers, payload and the two CRCs.
func EventFrame(kind, contentType string, payload []byte) []byte {
	return eventFrame(":event-type", "event", kind, contentType, payload)
}

// ExceptionFrame is an event-stream message that carries an error of the stream (kind is the error's name,
// such as "resourceNotFoundException").
func ExceptionFrame(kind string, payload []byte) []byte {
	return eventFrame(":exception-type", "exception", kind, "application/json", payload)
}

func eventFrame(kindHeader, msgType, kind, contentType string, payload []byte) []byte {
	var hdr []byte
	for _, h := range [][2]string{{kindHeader, kind}, {":content-type", contentType}, {":message-type", msgType}} {
		hdr = append(hdr, byte(len(h[0])))
		hdr = append(hdr, h[0]...)
		hdr = append(hdr, 7) // string
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(h[1])))
		hdr = append(hdr, h[1]...)
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(12+len(hdr)+len(payload)+4))
	b = binary.BigEndian.AppendUint32(b, uint32(len(hdr)))
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	b = append(b, hdr...)
	b = append(b, payload...)
	return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
}
