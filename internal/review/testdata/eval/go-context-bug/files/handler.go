package pager

import "strconv"

func Handle(items []string, q map[string]string) []string {
	page, _ := strconv.Atoi(q["page"])
	return Page(items, page, 20)
}
