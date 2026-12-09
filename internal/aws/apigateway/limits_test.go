package apigateway

import "testing"

func TestThrottleBucketAndQuota(t *testing.T) {
	s := &Service{}
	if !s.take("k", 1, 2) || !s.take("k", 1, 2) || s.take("k", 1, 2) {
		t.Fatal("a bucket of 2 must admit two calls and refuse the third")
	}
	if n, ok := number("1.5"); !ok || n != 1.5 {
		t.Fatalf("number read %v %v", n, ok)
	}
}
