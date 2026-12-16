package annotation

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var re = regexp.MustCompile(`(?m)^[/* \t]*@(\w+)(?:\((.*)\))?[ \t\r]*$`)

type Annotation struct {
	Name string
	Args []string
}

type List []Annotation

func Parse(comments []string) (List, error) {
	var list List

	for _, m := range re.FindAllStringSubmatch(strings.Join(comments, "\n"), -1) {
		name, rawArgs := m[1], m[2]

		var args []string
		if err := json.Unmarshal([]byte("["+rawArgs+"]"), &args); err != nil {
			return nil, fmt.Errorf("@%s: %w", name, err)
		}

		list = append(list, Annotation{Name: name, Args: args})
	}

	return list, nil
}

func (l List) Has(name string) bool {
	return slices.ContainsFunc(l, func(a Annotation) bool { return a.Name == name })
}

func (l List) Find(name string) List {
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
	for _, a := range l.Find(name) {
		out = append(out, a.Args...)
	}
	return out
}
