//go:build !go1.27

package harvest

import "testing"

// Regression test for D1: TestLog/TestReportLog used to grow by one entry per probe hit, forever.
func TestRecordTestLogLocked_IsBounded(t *testing.T) {
	TestLogMu.Lock()
	origLog, origRep := TestLog, TestReportLog
	TestLog, TestReportLog = nil, nil
	defer func() {
		TestLog, TestReportLog = origLog, origRep
		TestLogMu.Unlock()
	}()

	const hits = 50 * testLogCap
	for i := 0; i < hits; i++ {
		recordTestLogLocked(map[string]uint64{"i": uint64(i)}, ReportData{Line: i})
		if len(TestLog) >= 2*testLogCap || len(TestReportLog) >= 2*testLogCap {
			t.Fatalf("hit %d: log not bounded (TestLog=%d TestReportLog=%d)", i, len(TestLog), len(TestReportLog))
		}
	}
	if got := TestReportLog[len(TestReportLog)-1].Line; got != hits-1 {
		t.Fatalf("newest report entry lost: got line %d want %d", got, hits-1)
	}
	if got := TestLog[len(TestLog)-1]["i"]; got != hits-1 {
		t.Fatalf("newest trace entry lost: got %d want %d", got, hits-1)
	}
	if len(TestLog) < testLogCap || len(TestReportLog) < testLogCap {
		t.Fatalf("trimmed below cap: TestLog=%d TestReportLog=%d", len(TestLog), len(TestReportLog))
	}
}
