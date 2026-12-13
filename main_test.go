package main

import "testing"

func TestIPv6(t *testing.T) {
	ip, p, e := parseHexIPPort("00000000000000000000000001000000:01BB", true)
	if e != nil || ip != "::1" || p != 443 {
		t.Fatalf("%s %d %v", ip, p, e)
	}
}
func TestQueues(t *testing.T) {
	a, b, e := parseQueues("00000010:00000020")
	if e != nil || a != 16 || b != 32 {
		t.Fatal(a, b, e)
	}
}
func TestLifecycle(t *testing.T) {
	f := NewFinTracker()
	s := Socket{LocalIP: "::1", RemoteIP: "::1", Inode: "42", State: "ESTABLISHED"}
	f.Track(s, 0, 0)
	s.State = "CLOSE_WAIT"
	f.Track(s, 0, 0)
	c, _ := f.GetFinConnection(s)
	if c.Socket.StateChanges != 1 {
		t.Fatal(c)
	}
	f.Reconcile(nil)
	if _, ok := f.GetFinConnection(s); ok {
		t.Fatal("stale socket")
	}
}
func TestIPv6Filter(t *testing.T) {
	s := []Socket{{LocalIP: "2001:db8::1"}, {LocalIP: "2001:db8::2"}}
	v, e := filterSockets(s, "", "2001:db8::1", "", "", 0, false)
	if e != nil || len(v) != 1 {
		t.Fatal(v, e)
	}
}
func TestSingleRun(t *testing.T) {
	c := Config{}
	c.ApplyDefaults()
	if c.WatchInterval != 0 {
		t.Fatal(c.WatchInterval)
	}
}
