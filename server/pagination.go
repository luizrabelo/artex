package server

import "net/url"

// Shared offset-pagination conventions for list endpoints (R2).
//
// Pagination is opt-in per request: when neither `page` nor `size` is
// present the handler keeps its legacy full-list response byte-for-byte,
// so existing clients (the embedded UI) are unaffected. When either
// parameter is present the handler slices server-side and the response
// gains `total`, `page`, `size`, `total_pages`, `has_next`, `has_prev`
// alongside the endpoint's usual payload key.
const (
	defaultPageSize = 50
	maxPageSize     = 200
)

// parsePageParams reads page/size query params with clamps. paginated is
// true when the caller asked for paging at all (page or size present).
func parsePageParams(q url.Values) (page, size int, paginated bool) {
	_, hasPage := q["page"]
	_, hasSize := q["size"]
	paginated = hasPage || hasSize
	page = atoiDefault(q.Get("page"), 1)
	if page < 1 {
		page = 1
	}
	size = atoiDefault(q.Get("size"), defaultPageSize)
	if size < 1 {
		size = defaultPageSize
	}
	if size > maxPageSize {
		size = maxPageSize
	}
	return page, size, paginated
}

// addPageMeta stamps the pagination metadata onto an envelope response.
func addPageMeta(resp map[string]any, total, page, size int) {
	totalPages := 0
	if size > 0 {
		totalPages = (total + size - 1) / size
	}
	resp["total"] = total
	resp["page"] = page
	resp["size"] = size
	resp["total_pages"] = totalPages
	resp["has_next"] = page < totalPages
	resp["has_prev"] = page > 1
}

// slicePage returns the 1-based page slice of items (empty non-nil when
// the page is past the end) without mutating the input.
func slicePage[T any](items []T, page, size int) []T {
	if page < 1 {
		page = 1
	}
	if size < 1 {
		return []T{}
	}
	start := (page - 1) * size
	if start >= len(items) {
		return []T{}
	}
	end := start + size
	if end > len(items) {
		end = len(items)
	}
	out := make([]T, end-start)
	copy(out, items[start:end])
	return out
}
