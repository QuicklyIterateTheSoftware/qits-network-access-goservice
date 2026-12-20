package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRunDispatchAndUsage(t *testing.T) {
	var out, errBuf bytes.Buffer
	env := func(string) string { return "" }

	if code := run(nil, env, &out, &errBuf); code != exitUsage || !strings.Contains(errBuf.String(), "usage:") {
		t.Fatalf("empty args: code=%d stderr=%q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, env, &out, &errBuf); code != exitJoined || !strings.Contains(out.String(), "qits-node-tunnel join") {
		t.Fatalf("help: code=%d stdout=%q", code, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"bogus"}, env, &out, &errBuf); code != exitUsage {
		t.Fatalf("unknown cmd: code=%d", code)
	}

	if os.Geteuid() != 0 {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"join"}, env, &out, &errBuf); code != exitUsage || !strings.Contains(errBuf.String(), "must run as root") {
			t.Fatalf("non-root join: code=%d stderr=%q", code, errBuf.String())
		}
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"redeem"}, env, &out, &errBuf); code != exitUsage || !strings.Contains(errBuf.String(), "must run as root") {
			t.Fatalf("non-root redeem: code=%d stderr=%q", code, errBuf.String())
		}
	}

	j := newJoiner(&out, &errBuf)
	if j.dir != stateDir || j.client == nil || j.systemd == nil {
		t.Fatalf("unexpected joiner defaults: %+v", j)
	}
	_ = hasSystemd()
}

func TestLinkUpMessageAndOpenRoute(t *testing.T) {
	msg := linkUpMessage(7, 42)
	if len(msg) != unix.SizeofNlMsghdr+unix.SizeofIfInfomsg {
		t.Fatalf("unexpected message length %d", len(msg))
	}
	if kind := binary.NativeEndian.Uint16(msg[4:6]); kind != unix.RTM_NEWLINK {
		t.Fatalf("unexpected kind %d", kind)
	}
	if seq := binary.NativeEndian.Uint32(msg[8:12]); seq != 7 {
		t.Fatalf("unexpected seq %d", seq)
	}
	body := msg[unix.SizeofNlMsghdr:]
	if idx := binary.NativeEndian.Uint32(body[4:8]); idx != 42 {
		t.Fatalf("unexpected ifindex %d", idx)
	}
	if flags := binary.NativeEndian.Uint32(body[8:12]); flags != unix.IFF_UP {
		t.Fatalf("unexpected flags %d", flags)
	}

	fd, err := openRoute(unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("openRoute: %v", err)
	}
	_ = unix.Close(fd)
}
