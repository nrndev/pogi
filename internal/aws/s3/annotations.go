package s3

import (
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// Object annotations: named pieces of data kept beside an object version (PutObjectAnnotation and its family).

// Annotation is one annotation of an object.
func (a *Annotation) algo() string {
	if a.Algo == "" {
		return "CRC32"
	}
	return a.Algo
}

type Annotation struct {
	Data        []byte    `json:"data,omitempty"`
	ContentType string    `json:"contentType,omitempty"`
	ETag        string    `json:"etag"`
	Checksum    string    `json:"checksum"`
	Algo        string    `json:"algo,omitempty"` // checksum algorithm; empty means CRC32
	Modified    time.Time `json:"modified"`
}

func annotationName(q url.Values) (string, error) {
	name := q.Get("annotationName")
	if len(name) > 512 {
		return "", withExtra(core.Errorf(400, "AnnotationNameTooLong", "Your annotation name is too long."), "Size", strconv.Itoa(len(name)), "MaxSizeAllowed", "512")
	}
	if l := strings.ToLower(name); strings.HasPrefix(l, "aws") || strings.HasPrefix(l, "s3") {
		return "", core.Errorf(400, "InvalidAnnotation", "Your annotation name cannot start with 'aws' or 's3'.")
	}
	return name, nil
}

// checkAnnotationMatch checks x-amz-object-if-match against the object's ETag; the * form is not accepted.
func checkAnnotationMatch(h http.Header, o *Object) error {
	v := h.Get("x-amz-object-if-match")
	if v == "" {
		return nil
	}
	if v == "*" {
		return argErr("x-amz-object-if-match", v, "We don't accept the provided value of Object-If-Match header for this API")
	}
	if trimETag(v) != trimETag(o.ETag) {
		return errPrecondition("x-amz-object-if-match")
	}
	return nil
}

func (s *Service) putAnnotation(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, key string) error {
	q := r.URL.Query()
	name, err := annotationName(q)
	if err != nil {
		return err
	}
	data, trailers, err := readBody(r)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return core.Errorf(400, "EntityTooSmall", "Your proposed upload is smaller than the minimum allowed size")
	}
	algo, sum, err := verifyChecksums(r, trailers, data)
	if err != nil {
		return err
	}
	switch algo {
	case "CRC32C", "CRC64NVME", "SHA1", "SHA256", "SHA512":
	default:
		algo, sum = "CRC32", checksum("CRC32", data)
	}
	a := &Annotation{Data: data, ContentType: r.Header.Get("Content-Type"), ETag: etag(data), Checksum: sum, Algo: algo, Modified: time.Now().UTC()}
	err = s.withBucket(bucket, true, func(b *Bucket) error {
		o, err := lookup(w, b, key, q.Get("versionId"))
		if err != nil {
			return err
		}
		w.Header().Set("x-amz-object-version-id", o.VersionID)
		if err := checkAnnotationMatch(r.Header, o); err != nil {
			return err
		}
		if o.Annotations == nil {
			o.Annotations = map[string]*Annotation{}
		}
		o.Annotations[name] = a
		s.journal(b, key)
		return nil
	})
	if err != nil {
		return err
	}
	h := w.Header()
	h.Set("ETag", a.ETag)
	h.Set("x-amz-checksum-"+strings.ToLower(a.algo()), a.Checksum)
	h.Set("x-amz-checksum-type", "FULL_OBJECT")
	h.Set("x-amz-server-side-encryption", "AES256")
	return writeXML(w, 200, struct {
		XMLName        xml.Name `xml:"PutObjectAnnotationOutput"`
		Xmlns          string   `xml:"xmlns,attr"`
		Key            string   `xml:"Key"`
		AnnotationName string   `xml:"AnnotationName"`
	}{Xmlns: xmlns, Key: key, AnnotationName: name})
}

func (s *Service) getAnnotation(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, key string) error {
	q := r.URL.Query()
	name := q.Get("annotationName")
	var a *Annotation
	err := s.withBucket(bucket, false, func(b *Bucket) error {
		o, err := lookup(w, b, key, q.Get("versionId"))
		if err != nil {
			return err
		}
		w.Header().Set("x-amz-object-version-id", o.VersionID)
		if a = o.Annotations[name]; a == nil {
			return withExtra(core.Errorf(404, "NoSuchAnnotation", "The specified annotation does not exist."), "AnnotationName", name)
		}
		return nil
	})
	if err != nil {
		return err
	}
	h := w.Header()
	h.Set("ETag", a.ETag)
	h.Set("Last-Modified", a.Modified.Format(http.TimeFormat))
	h.Set("x-amz-checksum-"+strings.ToLower(a.algo()), a.Checksum)
	h.Set("x-amz-checksum-type", "FULL_OBJECT")
	h.Set("x-amz-server-side-encryption", "AES256")
	h.Set("Content-Type", a.ContentType)
	h.Set("Content-Length", strconv.Itoa(len(a.Data)))
	if r.Method != http.MethodHead {
		w.Write(a.Data)
	}
	return nil
}

func (s *Service) deleteAnnotation(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, key string) error {
	q := r.URL.Query()
	name, err := annotationName(q)
	if err != nil {
		return err
	}
	return s.withBucket(bucket, true, func(b *Bucket) error {
		o, err := lookup(w, b, key, q.Get("versionId"))
		if err != nil {
			return err
		}
		w.Header().Set("x-amz-object-version-id", o.VersionID)
		if err := checkAnnotationMatch(r.Header, o); err != nil {
			return err
		}
		delete(o.Annotations, name)
		s.journal(b, key)
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
}

func (s *Service) listAnnotations(w http.ResponseWriter, r *http.Request, c *core.Ctx, bucket, key string) error {
	q := r.URL.Query()
	prefix, limit := q.Get("annotation-prefix"), 1000
	if q.Has("annotation-prefix") && (prefix == "" || strings.HasPrefix(prefix, "/")) {
		return core.Errorf(400, "InvalidPrefix", "The annotation prefix you have provided is invalid.")
	}
	if v := q.Get("max-annotation-results"); v != "" {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil {
			return argErr("max-annotation-results", v, "Provided max-annotation-results not an integer or within integer range")
		}
		if n < 1 {
			return argErr("max-annotation-results", v, "Argument max-annotation-results must be an integer between 1 and 1000")
		}
		limit = min(int(n), 1000)
	}
	after := ""
	if tok := q.Get("annotation-token"); tok != "" {
		raw, err := base64.RawURLEncoding.DecodeString(tok)
		if err != nil || !strings.HasPrefix(string(raw), tokenPrefix) {
			return argErr("annotation-token", tok, "The annotation token provided is incorrect")
		}
		after = strings.TrimPrefix(string(raw), tokenPrefix)
	}
	type entry struct {
		AnnotationName    string `xml:"AnnotationName"`
		LastModified      string `xml:"LastModified"`
		ETag              string `xml:"ETag"`
		ChecksumAlgorithm string `xml:"ChecksumAlgorithm"`
		Size              int    `xml:"Size"`
	}
	out := struct {
		XMLName             xml.Name `xml:"ListObjectAnnotationsOutput"`
		Xmlns               string   `xml:"xmlns,attr"`
		Annotations         []entry  `xml:"Annotations>AnnotationEntry"`
		Bucket              string   `xml:"Bucket"`
		Key                 string   `xml:"Key"`
		AnnotationCount     int      `xml:"AnnotationCount"`
		IsTruncated         bool     `xml:"IsTruncated"`
		NextAnnotationToken string   `xml:"NextAnnotationToken,omitempty"`
	}{Xmlns: xmlns, Bucket: bucket, Key: key}
	err := s.withBucket(bucket, false, func(b *Bucket) error {
		o, err := lookup(w, b, key, q.Get("versionId"))
		if err != nil {
			return err
		}
		w.Header().Set("x-amz-object-version-id", o.VersionID)
		names := make([]string, 0, len(o.Annotations))
		for n := range o.Annotations {
			if strings.HasPrefix(n, prefix) && n > after {
				names = append(names, n)
			}
		}
		slices.Sort(names)
		for _, n := range names {
			if len(out.Annotations) == limit {
				out.IsTruncated = true
				out.NextAnnotationToken = base64.RawURLEncoding.EncodeToString([]byte(tokenPrefix + out.Annotations[limit-1].AnnotationName))
				break
			}
			a := o.Annotations[n]
			out.Annotations = append(out.Annotations, entry{n, a.Modified.Format(core.ISO), a.ETag, "CRC32", len(a.Data)})
		}
		out.AnnotationCount = len(out.Annotations)
		return nil
	})
	if err != nil {
		return err
	}
	return writeXML(w, 200, out)
}
