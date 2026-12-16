package generator

import (
	"fmt"
	"regexp"
	"slices"

	"github.com/hedgehog-pm/authzed-codegen/internal/annotation"
)

var permissionTagPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z][a-z0-9]*)*$`)

func applyPermissionAnnotations(permission *PermissionView, comments []string) error {
	annotations, err := annotation.Parse(comments)
	if err != nil {
		return err
	}

	for _, a := range annotations.Find("tag") {
		if len(a.Args) == 0 {
			return fmt.Errorf("@tag requires at least one tag")
		}
		for _, tag := range a.Args {
			if !permissionTagPattern.MatchString(tag) {
				return fmt.Errorf("@tag requires lower_snake_case tags")
			}
			if !slices.Contains(permission.Tags, tag) {
				permission.Tags = append(permission.Tags, tag)
			}
		}
	}

	descriptions := annotations.Find("description")
	if len(descriptions) > 0 {
		if len(descriptions) != 1 || len(descriptions[0].Args) != 1 {
			return fmt.Errorf("@description requires exactly one string and may only be specified once")
		}
		permission.Description = descriptions[0].Args[0]
	}

	return nil
}
