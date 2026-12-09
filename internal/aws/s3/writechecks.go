package s3

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// Checks of the headers a write (PutObject, CopyObject, CreateMultipartUpload) carries, with S3's words.

var (
	sseMethods = []string{"AES256", "aws:kms", "aws:kms:dsse"}
	wormModes  = []string{"GOVERNANCE", "COMPLIANCE"}
)

// checkWriteHeaders refuses a closed-enum header with a value S3 does not know, and bad inline tags or redirects.
func checkWriteHeaders(h http.Header) error {
	if v := h.Get(sseHeader); v != "" && !slices.Contains(sseMethods, v) {
		return argErr("x-amz-server-side-encryption", v, "The encryption method specified is not supported")
	}
	if v := h.Get("X-Amz-Object-Lock-Mode"); v != "" && !slices.Contains(wormModes, v) {
		return argErr("x-amz-object-lock-mode", v, "Unknown wormMode directive.")
	}
	if v := h.Get("X-Amz-Website-Redirect-Location"); v != "" && !strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://") {
		return core.Errorf(400, "InvalidRedirectLocation", "The website redirect location must have a prefix of 'http://' or 'https://' or '/'.")
	}
	if t := h.Get("X-Amz-Tagging"); t != "" {
		var tags [][2]string
		seen := map[string]bool{}
		for _, pair := range strings.Split(t, "&") {
			k, v, _ := strings.Cut(pair, "=")
			k, _ = url.QueryUnescape(k)
			v, _ = url.QueryUnescape(v)
			if strings.Contains(v, "=") && !strings.Contains(pair, "%3D") && !strings.Contains(pair, "%3d") || seen[k] {
				return argErr("x-amz-tagging", t, "The header 'x-amz-tagging' shall be encoded as UTF-8 then URLEncoded URL query parameters without tag name duplicates.")
			}
			seen[k] = true
			tags = append(tags, [2]string{k, v})
		}
		if err := checkTags(tags); err != nil {
			return err
		}
	}
	return nil
}

// checksumLen is the byte length of each checksum's value.
var checksumLen = map[string]int{"CRC32": 4, "CRC32C": 4, "CRC64NVME": 8, "SHA1": 20, "SHA256": 32}

// checkChecksumHeaders refuses a request with two checksum headers, or one whose value is not a checksum.
func checkChecksumHeaders(h http.Header) error {
	n := 0
	for a, size := range checksumLen {
		name := "x-amz-checksum-" + strings.ToLower(a)
		v := h.Get(name)
		if v == "" {
			continue
		}
		n++
		if b, err := base64.StdEncoding.DecodeString(v); err != nil || len(b) != size {
			return invalidReq("Value for %s header is invalid.", name)
		}
	}
	if n > 1 {
		return invalidReq("Expecting a single x-amz-checksum- header. Multiple checksum Types are not allowed.")
	}
	return nil
}
