package docker

import (
	"cmp"
	"slices"
	"strings"
	"sync"
)

// Default is an image a service runs when the user names none.
type Default struct{ Service, Image string }

var (
	defaultsMu sync.Mutex
	defaults   []Default
)

// RegisterImage records the default image of a service and returns it, so a service can write
// `const image = ...; var _ = docker.RegisterImage("mwaa", image)`. `pogi pull --all` downloads
// every registered image, so a service that registers its image cannot be missed there.
func RegisterImage(service, image string) string {
	defaultsMu.Lock()
	defer defaultsMu.Unlock()
	d := Default{service, image}
	if !slices.Contains(defaults, d) {
		defaults = append(defaults, d)
	}
	return image
}

// DefaultImages are the registered images, sorted by service and image.
func DefaultImages() []Default {
	defaultsMu.Lock()
	defer defaultsMu.Unlock()
	out := slices.Clone(defaults)
	slices.SortFunc(out, func(a, b Default) int {
		return cmp.Or(strings.Compare(a.Service, b.Service), strings.Compare(a.Image, b.Image))
	})
	return out
}
