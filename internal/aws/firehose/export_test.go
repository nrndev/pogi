package firehose

import "time"

// The tests put to a stream right after creating it and expect a deleted one to be gone, so the CREATING
// and DELETING windows start closed; TestStreamStates opens them.
func init() { creatingFor, deletingFor = 0, 0 }

func SetWindows(creating, deleting time.Duration) { creatingFor, deletingFor = creating, deleting }
