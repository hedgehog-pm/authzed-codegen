package annotation

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var re = regexp.MustCompile(`^@([a-zA-Z_]\w*)(?:\((.*)\))?$`)

type Annotation struct {
	Name string
	Args []string
}

type List []Annotation

func Parse(comments []string) (List, error) {
	var list List

	for _, comment := range comments {
		for _, line := range strings.Split(comment, "\n") {
			line = strings.TrimSpace(line)
			line = strings.TrimSpace(strings.TrimSuffix(strings.TrimLeft(line, "/* \t"), "*/"))
			if !strings.HasPrefix(line, "@") {
				continue
			}

			match := re.FindStringSubmatch(line)
			if match == nil {
				return nil, fmt.Errorf("invalid annotation %q", line)
			}

			a := Annotation{Name: match[1]}
			if match[2] != "" {
				var values []*string
				if err := json.Unmarshal([]byte("["+match[2]+"]"), &values); err != nil {
					return nil, fmt.Errorf("@%s: %w", a.Name, err)
				}
				for _, value := range values {
					if value == nil {
						return nil, fmt.Errorf("@%s: expected string argument", a.Name)
					}
					a.Args = append(a.Args, *value)
				}
			}

			list = append(list, a)
		}
	}

	return list, nil
}

func (l List) Has(name string) bool {
	return slices.ContainsFunc(l, func(a Annotation) bool { return a.Name == name })
}

func (l List) All(name string) List {
	var out List
	for _, a := range l {
		if a.Name == name {
			out = append(out, a)
		}
	}
	return out
}

func (l List) Args(name string) []string {
	var out []string
	for _, a := range l.All(name) {
		out = append(out, a.Args...)
	}
	return out
}
