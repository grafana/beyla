package installer

import (
	"fmt"
	"io"
	"os"
	"strings"
)

type provisioningPlan struct {
	validate    bool
	environment []string
	credentials bool
}

func planProvisioning(host Host, manifest Manifest, payload *Payload) (provisioningPlan, error) {
	if payload == nil {
		return provisioningPlan{}, nil
	}
	if err := rejectConflictingFiles(host, manifest, payload); err != nil {
		return provisioningPlan{}, err
	}
	return planValidation(host, payload)
}

func rejectConflictingFiles(host Host, manifest Manifest, payload *Payload) error {
	var conflicting []string
	for _, name := range payload.names() {
		destination := payloadDestination(name)
		existing, err := readFileIfPresent(host.Path(destination))
		if err != nil {
			return err
		}
		if existing != nil && !installerWrote(existing, manifest, destination) {
			conflicting = append(conflicting, name)
		}
	}
	if len(conflicting) > 0 {
		return fmt.Errorf("the configuration payload was not applied: %s in /etc/grafana-opentelemetry exist and were not written by this installer; remove them first, or run uninstall --purge if it is installed", strings.Join(conflicting, ", "))
	}
	return nil
}

func planValidation(host Host, payload *Payload) (provisioningPlan, error) {
	_, setsConfiguration := payload.Files["config.alloy"]
	_, setsEnvironment := payload.Files[alloyEnvironmentName]
	if !setsConfiguration && !setsEnvironment {
		return provisioningPlan{}, nil
	}
	content, present, err := effectiveAlloyEnvironment(host, payload)
	if err != nil {
		return provisioningPlan{}, err
	}
	plan := provisioningPlan{validate: true, credentials: present}
	if present {
		if plan.environment, err = parseEnvironmentFile(content); err != nil {
			return provisioningPlan{}, fmt.Errorf("%s: %w", alloyEnvironmentName, err)
		}
	}
	return plan, nil
}

func effectiveAlloyEnvironment(host Host, payload *Payload) ([]byte, bool, error) {
	if content, provided := payload.Files[alloyEnvironmentName]; provided {
		return content, true, nil
	}
	content, err := readFileIfPresent(host.Path(alloyEnvironmentDestination()))
	return content, content != nil, err
}

func warnAboutAlloyEnvironmentPermissions(host Host, warnings io.Writer) {
	if warnings == nil {
		return
	}
	info, err := os.Stat(host.Path(alloyEnvironmentDestination()))
	if err == nil && info.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(warnings, "warning: %s is accessible by other users; restrict it with chmod 600\n", alloyEnvironmentDestination())
	}
}

func WarnAboutPersonalizedExecutable(info os.FileInfo, payload *Payload, warnings io.Writer) {
	if _, hasCredentials := payload.Files[alloyEnvironmentName]; hasCredentials && info.Mode().Perm()&0o077 != 0 {
		fmt.Fprintln(warnings, "warning: this executable holds credentials and is accessible by other users; restrict it with chmod 700 and delete it after use")
	}
}
