package sqs

import (
	"strings"
	"testing"
	"time"
)

func TestMessageAttributeRules(t *testing.T) {
	bad := map[string]msgAttr{
		"AWS.x":     {DataType: "String", StringValue: "v"},
		"a..b":      {DataType: "String", StringValue: "v"},
		"has space": {DataType: "String", StringValue: "v"},
		"n":         {DataType: "Number", StringValue: "abc"},
		"s":         {DataType: "Strin", StringValue: "v"},
		"b":         {DataType: "Binary", StringValue: "aGk="},
	}
	for name, a := range bad {
		if _, err := checkUserAttrs(map[string]msgAttr{name: a}); err == nil {
			t.Errorf("attribute %q %+v was accepted", name, a)
		}
	}
	good := map[string]msgAttr{"n": {DataType: "Number", StringValue: "1e3"}}
	if _, err := checkUserAttrs(good); err != nil || good["n"].StringValue != "1000" {
		t.Errorf("1e3 = %q, %v; want 1000", good["n"].StringValue, err)
	}
}

func TestReceiptHandles(t *testing.T) {
	q := &Queue{Attrs: map[string]string{"FifoQueue": "true"}}
	m := &Message{ID: "11111111-2222-3333-4444-555555555555", Receives: 1, VisibleAt: time.Now().Add(time.Minute)}
	q.Messages = []*Message{m}
	h := q.newReceipt(m)
	if got, stale, err := q.findReceipt(h + strings.Repeat("x", 900)); got != m || stale || err != nil {
		t.Fatalf("padded handle = %v %v %v", got, stale, err)
	}
	if _, _, err := q.findReceipt("x" + h); err == nil {
		t.Error("a handle with characters in front was accepted")
	}
	if _, stale, _ := (&Queue{ID: q.ID, Attrs: q.Attrs, Messages: q.Messages}).findReceipt(h); stale {
		t.Error("a live handle is stale")
	}
	m.VisibleAt = time.Now().Add(-time.Second) // visible again: a FIFO handle has expired
	if _, stale, _ := q.findReceipt(h); !stale {
		t.Error("a FIFO handle of a visible message did not expire")
	}
}

func TestPolicyLimits(t *testing.T) {
	out, err := normalizePolicy(`{"Statement":[{"Principal":{"AWS":["123456789012","arn:aws:iam::123456789012:root"]},"Action":"sqs:SendMessage"}]}`)
	if err != nil || !strings.Contains(out, `"AWS":"arn:aws:iam::123456789012:root"`) {
		t.Errorf("principals not collapsed: %s %v", out, err)
	}
	if _, err := normalizePolicy(`{"Statement":[{"Action":["a","b","c","d","e","f","g","h"]}]}`); err == nil {
		t.Error("8 actions were accepted")
	}
}

func TestPaging(t *testing.T) {
	items := []string{"a", "b", "c"}
	one := 1
	p, next, _ := page(items, &one, "")
	p2, _, _ := page(items, &one, next)
	if len(p) != 1 || p[0] != "a" || p2[0] != "b" {
		t.Errorf("pages %v %v", p, p2)
	}
	if _, _, err := page(items, nil, "forged"); err == nil {
		t.Error("a forged token was accepted")
	}
}
