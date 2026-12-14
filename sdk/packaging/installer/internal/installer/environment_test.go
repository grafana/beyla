package installer

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestEnvironmentFileSupportedSyntax(t *testing.T) {
	content := "# comment\n; another\n\nPLAIN=value\n  SPACED=  padded value  \nSINGLE='a \"b\" \\c'\nDOUBLE=\"a \\\"b\\\" \\\\c\"\nEMPTY=\n_UNDER_1=x\n"
	environment, err := parseEnvironmentFile([]byte(content))
	if err != nil {
		t.Fatal(err)
	}
	expected := []string{"PLAIN=value", "SPACED=padded value", `SINGLE=a "b" \c`, `DOUBLE=a "b" \c`, "EMPTY=", "_UNDER_1=x"}
	assertEqual(t, strings.Join(environment, "|"), strings.Join(expected, "|"))
}

func TestEnvironmentFileRejectsUnsupportedSyntax(t *testing.T) {
	unsupported := map[string]string{
		"no equals":                      "JUST_A_NAME\n",
		"space before equals":            "A =b\n",
		"digit first":                    "1A=b\n",
		"dash in name":                   "A-B=c\n",
		"empty name":                     "=value\n",
		"export":                         "export A=b\n",
		"line continuation":              "A=b\\\n",
		"hash comment continuation":      "# note\\\nA=b\n",
		"semicolon comment continuation": "; note\\\nA=b\n",
		"unquoted quote":                 "A=b\"c\n",
		"unquoted backslash":             "A=b\\nc\n",
		"unterminated single":            "A='b\n",
		"unterminated double":            "A=\"b\n",
		"text after quote":               "A='b'c\n",
		"inner single quote":             "A='b'c'\n",
		"unknown escape":                 "A=\"b\\nc\"\n",
		"unescaped inner quote":          "A=\"b\"c\"\n",
		"carriage return":                "A=b\r\n",
	}
	for name, content := range unsupported {
		if _, err := parseEnvironmentFile([]byte(content)); err == nil {
			t.Errorf("%s: accepted %q", name, content)
		}
	}
}

func TestEnvironmentFileErrorsNameTheLineNotTheValue(t *testing.T) {
	_, err := parseEnvironmentFile([]byte("GOOD=1\nBAD=\"secret-value\\n\"\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2") || strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("got %v", err)
	}
}

func TestValidationFailureHidesTheOutputWhenCredentialsAreConfigured(t *testing.T) {
	err := validationFailure(errors.New("failed"), []byte("leaks SECRET-TOKEN"), true)
	if strings.Contains(err.Error(), "SECRET-TOKEN") {
		t.Fatalf("got %v", err)
	}
}

func TestValidationFailureShowsTheOutputWithoutCredentials(t *testing.T) {
	err := validationFailure(errors.New("failed"), []byte("line 3: unexpected token"), false)
	if !strings.Contains(err.Error(), "unexpected token") {
		t.Fatalf("got %v", err)
	}
}

func TestValidationFailureReportsTheExitStatus(t *testing.T) {
	failure := exec.Command("sh", "-c", "exit 3").Run()
	if err := validationFailure(failure, nil, true); !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("got %v", err)
	}
}

func TestValidationEnvironmentHasTheHostnameOfTheUnit(t *testing.T) {
	hostname, _ := os.Hostname()
	if !isOneOf("HOSTNAME="+hostname, validationEnvironment(nil)) {
		t.Fatal("HOSTNAME is missing")
	}
}

func TestValidationEnvironmentLetsTheAlloyEnvironmentOverrideTheHostname(t *testing.T) {
	environment := validationEnvironment([]string{"HOSTNAME=from-alloy-env"})
	command := exec.Command("sh", "-c", "printf %s \"$HOSTNAME\"")
	command.Env = environment
	output, err := command.Output()
	if err != nil || string(output) != "from-alloy-env" {
		t.Fatalf("got %q, %v", output, err)
	}
}
