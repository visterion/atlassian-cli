//go:build linux

package cmd_test

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// openPTY opens a fresh Unix98 pseudo-terminal pair, returning the master
// and slave ends as *os.File. It exists purely to give
// TestVersionCommandUsesRedirectedStreamForTTYDetection a real character
// device that term.IsTerminal recognises as a terminal — a plain
// *os.File backed by a regular file or a bytes.Buffer never does, and
// that is exactly why this test needs one: both of those report "not a
// terminal" regardless of whether render.DetectOptions was wired to the
// redirected cobra writer (correct) or to the real process os.Stdout by
// name (the review round 2 / N-5 regression this test guards). Without a
// genuine tty to swap the real os.Stdout out for, the two implementations
// are behaviourally indistinguishable in any environment — including this
// one — where the test binary's own stdout is not a terminal.
//
// golang.org/x/sys/unix is already a direct dependency of this module
// (internal/config, internal/transport); this adds no new one.
func openPTY() (master, slave *os.File, err error) {
	ptmxFd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("opening /dev/ptmx: %w", err)
	}
	master = os.NewFile(uintptr(ptmxFd), "/dev/ptmx")

	// TIOCSPTLCK takes a pointer to the lock value, not the value itself
	// (see ioctl_tty(2)); IoctlSetInt passes the raw value as the ioctl
	// argument, which the kernel then dereferences as a pointer and faults
	// on ("bad address"). IoctlSetPointerInt passes &value, matching what
	// the kernel actually expects.
	if err := unix.IoctlSetPointerInt(ptmxFd, unix.TIOCSPTLCK, 0); err != nil {
		master.Close()
		return nil, nil, fmt.Errorf("unlocking pty: %w", err)
	}
	n, err := unix.IoctlGetInt(ptmxFd, unix.TIOCGPTN)
	if err != nil {
		master.Close()
		return nil, nil, fmt.Errorf("reading pty number: %w", err)
	}

	slavePath := fmt.Sprintf("/dev/pts/%d", n)
	slaveFd, err := unix.Open(slavePath, unix.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return nil, nil, fmt.Errorf("opening %s: %w", slavePath, err)
	}
	slave = os.NewFile(uintptr(slaveFd), slavePath)
	return master, slave, nil
}
