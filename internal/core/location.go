package core

import (
	"cmp"
	"encoding/json"
	"regexp"
)

// placeInPath finds a Google Cloud or Azure place in a URL: .../locations/X/..., /regions/X/... or /zones/X/...
var placeInPath = regexp.MustCompile(`/(?:locations|regions|zones)/([^/?]+)`)

// zoneSuffix is the "-a" of a Google zone such as us-central1-a.
var zoneSuffix = regexp.MustCompile(`^([a-z]+-[a-z]+[0-9]+)-[a-z]$`)

// maxLocationBody is the largest body read for a location; a bigger one is a list, not a resource.
const maxLocationBody = 32 << 10

// logLocation is the place a Google Cloud or Azure request is logged under, as the Activity drawer
// shows it. These clouds have no region on the request, so it comes from the URL, the request body
// ("location", "region" or "zone"), or, for Azure, the location of the resource in the response.
// It is "global" when none is named.
func logLocation(cloud, path string, reqBody, respBody []byte) string {
	if m := placeInPath.FindStringSubmatch(path); m != nil {
		return regionOfZone(m[1])
	}
	bodies := [][]byte{reqBody}
	if cloud == Azure {
		bodies = append(bodies, respBody)
	}
	for _, b := range bodies {
		var v struct{ Location, Region, Zone string }
		if len(b) > 0 && len(b) <= maxLocationBody && json.Unmarshal(b, &v) == nil {
			if p := cmp.Or(v.Location, v.Region, v.Zone); p != "" {
				return regionOfZone(p)
			}
		}
	}
	return "global"
}

// regionOfZone turns a Google zone into its region and leaves anything else as it is.
func regionOfZone(p string) string {
	if m := zoneSuffix.FindStringSubmatch(p); m != nil {
		return m[1]
	}
	return p
}

// logRegion is the region a finished request is logged under: AWS's own, or the place the other
// clouds' request names.
func (c *Ctx) logRegion(path string, respBody []byte) string {
	if c.Cloud == Azure || c.Cloud == GCP {
		return logLocation(c.Cloud, path, c.body, respBody)
	}
	return c.Region
}
