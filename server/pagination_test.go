package server

import (
	"net/url"
	"testing"
)

func TestParsePageParams(t *testing.T) {
	cases := []struct {
		q          string
		page, size int
		paginated  bool
	}{
		{"", 1, 50, false},
		{"page=2", 2, 50, true},
		{"size=10", 1, 10, true},
		{"page=3&size=25", 3, 25, true},
		{"page=0&size=0", 1, 50, true},
		{"page=-4&size=-9", 1, 50, true},
		{"size=99999", 1, 200, true},
		{"page=abc&size=xyz", 1, 50, true},
		{"other=1", 1, 50, false},
	}
	for _, tc := range cases {
		q, _ := url.ParseQuery(tc.q)
		page, size, paginated := parsePageParams(q)
		if page != tc.page || size != tc.size || paginated != tc.paginated {
			t.Errorf("q=%q: got page=%d size=%d paginated=%v want %d/%d/%v", tc.q, page, size, paginated, tc.page, tc.size, tc.paginated)
		}
	}
}

func TestSlicePage(t *testing.T) {
	items := []int{1, 2, 3, 4, 5}
	cases := []struct {
		page, size int
		want       []int
	}{
		{1, 2, []int{1, 2}},
		{2, 2, []int{3, 4}},
		{3, 2, []int{5}},
		{4, 2, []int{}},
		{1, 50, []int{1, 2, 3, 4, 5}},
		{0, 2, []int{1, 2}},
		{1, 0, []int{}},
	}
	for _, tc := range cases {
		got := slicePage(items, tc.page, tc.size)
		if len(got) != len(tc.want) {
			t.Fatalf("page=%d size=%d: got %v want %v", tc.page, tc.size, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("page=%d size=%d: got %v want %v", tc.page, tc.size, got, tc.want)
			}
		}
	}
	// Input untouched.
	if items[0] != 1 || items[4] != 5 {
		t.Fatalf("slicePage mutated input: %v", items)
	}
}

func TestAddPageMeta(t *testing.T) {
	resp := map[string]any{}
	addPageMeta(resp, 95, 2, 10)
	if resp["total"] != 95 || resp["page"] != 2 || resp["size"] != 10 ||
		resp["total_pages"] != 10 || resp["has_next"] != true || resp["has_prev"] != true {
		t.Fatalf("meta wrong: %v", resp)
	}
	resp2 := map[string]any{}
	addPageMeta(resp2, 0, 1, 50)
	if resp2["total_pages"] != 0 || resp2["has_next"] != false || resp2["has_prev"] != false {
		t.Fatalf("empty meta wrong: %v", resp2)
	}
	resp3 := map[string]any{}
	addPageMeta(resp3, 50, 1, 50)
	if resp3["total_pages"] != 1 || resp3["has_next"] != false {
		t.Fatalf("exact-fit meta wrong: %v", resp3)
	}
}
