package generator

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var permissionTagPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z][a-z0-9]*)*$`)

func applyPermissionAnnotations(permission *PermissionView, comments []string) error {
	var hasDescription bool

	for _, comment := range comments {
		for _, line := range strings.Split(comment, "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(strings.TrimLeft(line, "/* \t"), "*/"))
			name, arguments, ok := strings.Cut(line, "(")
			name = strings.TrimSpace(name)
			if name != "@tag" && name != "@description" {
				continue
			}

			arguments, closed := strings.CutSuffix(arguments, ")")
			if !ok || !closed {
				return fmt.Errorf("invalid annotation %q", line)
			}

			var values []*string
			if err := json.Unmarshal([]byte("["+arguments+"]"), &values); err != nil {
				return fmt.Errorf("invalid %s: %w", name, err)
			}

			switch name {
			case "@tag":
				if len(values) == 0 {
					return fmt.Errorf("@tag requires at least one tag")
				}

				for _, value := range values {
					if value == nil || !permissionTagPattern.MatchString(*value) {
						return fmt.Errorf("@tag requires lower_snake_case tags")
					}
					if !slices.Contains(permission.Tags, *value) {
						permission.Tags = append(permission.Tags, *value)
					}
				}
			case "@description":
				if hasDescription || len(values) != 1 || values[0] == nil {
					return fmt.Errorf("@description requires exactly one string and may only be specified once")
				}
				permission.Description = *values[0]
				hasDescription = true
			}
		}
	}

	return nil
}
