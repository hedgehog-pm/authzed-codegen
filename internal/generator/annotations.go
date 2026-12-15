package generator

import (
	"fmt"
	"strconv"
	"strings"
)

func parseRelationAnnotations(comments []string) (assignable bool, description string, err error) {
	var hasDescription bool
	for _, comment := range comments {
		for _, line := range strings.Split(comment, "\n") {
			line = strings.TrimSpace(line)
			line = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(line, "//"), "/*"), "*/"))
			line = strings.TrimSpace(strings.TrimPrefix(line, "*"))

			switch {
			case line == "@assignable":
				if assignable {
					return false, "", fmt.Errorf("duplicate @assignable")
				}
				assignable = true
			case strings.HasPrefix(line, "@description("):
				if hasDescription {
					return false, "", fmt.Errorf("duplicate @description")
				}
				value, ok := strings.CutSuffix(strings.TrimPrefix(line, "@description("), ")")
				if !ok {
					return false, "", fmt.Errorf("invalid @description: %s", line)
				}
				value = strings.TrimSpace(value)
				if !strings.HasPrefix(value, "\"") {
					return false, "", fmt.Errorf("@description requires a double-quoted string")
				}
				description, err = strconv.Unquote(value)
				if err != nil {
					return false, "", fmt.Errorf("invalid @description: %w", err)
				}
				hasDescription = true
			}
		}
	}
	return assignable, description, nil
}
