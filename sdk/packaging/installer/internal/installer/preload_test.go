package installer

import "testing"

const entry = "/opt/grafana-opentelemetry/current/injector/libotelinject.so"

func TestAddingEntryToEmptyContent(t *testing.T) {
	assertEqual(t, withPreloadEntry("", entry), entry+"\n")
}

func TestAddingEntryKeepsForeignEntries(t *testing.T) {
	assertEqual(t, withPreloadEntry("/lib/foreign.so\n", entry), "/lib/foreign.so\n"+entry+"\n")
}

func TestAddingEntryAfterUnterminatedLineStartsNewLine(t *testing.T) {
	assertEqual(t, withPreloadEntry("/lib/foreign.so", entry), "/lib/foreign.so\n"+entry+"\n")
}

func TestAddingExistingEntryChangesNothing(t *testing.T) {
	content := "/lib/foreign.so " + entry + "\n"
	assertEqual(t, withPreloadEntry(content, entry), content)
}

func TestRemovingEntryKeepsForeignLines(t *testing.T) {
	assertEqual(t, withoutPreloadEntry("/lib/foreign.so\n"+entry+"\n", entry), "/lib/foreign.so\n")
}

func TestRemovingEntryKeepsForeignEntriesOnTheSameLine(t *testing.T) {
	assertEqual(t, withoutPreloadEntry("/lib/a.so "+entry+" /lib/b.so\n", entry), "/lib/a.so /lib/b.so\n")
}

func TestRemovingOnlyEntryLeavesNothingToKeep(t *testing.T) {
	assertEqual(t, withoutPreloadEntry(entry+"\n", entry), "")
}

func TestRemovingAbsentEntryChangesNothing(t *testing.T) {
	assertEqual(t, withoutPreloadEntry("/lib/foreign.so\n", entry), "/lib/foreign.so\n")
}

func TestRemovingEntryFromAColonSeparatedLineKeepsTheOthers(t *testing.T) {
	assertEqual(t, withoutPreloadEntry("/lib/a.so:"+entry+":/lib/b.so\n", entry), "/lib/a.so /lib/b.so\n")
}

func TestRemovingTheOnlyEntryOfAColonSeparatedLineLeavesNothing(t *testing.T) {
	assertEqual(t, withoutPreloadEntry(entry+":\n", entry), "")
}

func TestACommentedEntryIsNotAnEntry(t *testing.T) {
	content := "# " + entry + "\n/lib/foreign.so # " + entry + "\n"
	if containsPreloadEntry(content, entry) {
		t.Fatal("found an entry in a comment")
	}
	assertEqual(t, withPreloadEntry(content, entry), content+entry+"\n")
	assertEqual(t, withoutPreloadEntry(content, entry), content)
}

func TestRemovingEntryKeepsTheCommentOfItsLine(t *testing.T) {
	assertEqual(t, withoutPreloadEntry(entry+" /lib/a.so # keep\n", entry), "/lib/a.so # keep\n")
	assertEqual(t, withoutPreloadEntry(entry+" # keep\n", entry), "# keep\n")
}

func TestACommentedOtherInstallationIsNotAnotherInstallation(t *testing.T) {
	commented := "# /opt/old/current/injector/libotelinject.so\n"
	if others := otherInstallationEntries(commented, entry); len(others) != 0 {
		t.Fatalf("got %v", others)
	}
	live := "/opt/old/current/injector/libotelinject.so:/lib/a.so\n"
	if others := otherInstallationEntries(live, entry); len(others) != 1 {
		t.Fatalf("got %v", others)
	}
}

func assertEqual(t *testing.T, actual, expected string) {
	t.Helper()
	if actual != expected {
		t.Fatalf("got %q, want %q", actual, expected)
	}
}
