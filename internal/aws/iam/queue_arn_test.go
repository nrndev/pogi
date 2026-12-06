package iam

import (
	"testing"

	"github.com/nrndev/pogi/internal/core"
)

// A queue's ARN uses the account in its URL, not the caller's.
func TestQueueARNUsesTheQueuesAccount(t *testing.T) {
	c := &core.Ctx{Account: "111111111111", Region: "us-east-1"}
	for url, want := range map[string]string{
		"http://localhost:7644/222222222222/jobs":               "arn:aws:sqs:us-east-1:222222222222:jobs",
		"http://sqs.us-east-1.localhost:7644/111111111111/jobs": "arn:aws:sqs:us-east-1:111111111111:jobs",
		"http://localhost:7644/jobs":                            "arn:aws:sqs:us-east-1:111111111111:jobs", // no account in the URL
		"http://localhost:7644/222222222222/jobs.fifo/":         "arn:aws:sqs:us-east-1:222222222222:jobs.fifo",
	} {
		if got := queueARN(c, url); got != want {
			t.Errorf("queueARN(%s) = %s, want %s", url, got, want)
		}
	}
}
