package apigateway

import "testing"

func TestThrottleBucketAndQuota(t *testing.T) {
	s := &Service{}
	for i := range 2 {
		if !s.take("k", 1, 2) {
			t.Fatalf("a bucket of 2 must admit call %d", i+1)
		}
	}
	if s.take("k", 1, 2) {
		t.Fatal("a bucket of 2 must refuse the third call")
	}
	if n, ok := number("1.5"); !ok || n != 1.5 {
		t.Fatalf("number read %v %v", n, ok)
	}
}
