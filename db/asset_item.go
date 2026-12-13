package db

import (
	"fmt"
	"strings"
)

// AssetItem is the shared shape for one asset record arriving from outside
// the typed request structs: bulk API inserts and scanner-output ingestion
// both build these and hand them to ApplyAssetItem. The JSON tags mirror the
// asset fields used by the HTTP API and the agent's insert_assets tool so a
// value can round-trip between them unchanged.
type AssetItem struct {
	Type string `json:"type"`

	// root_domain / subdomain
	Domain      string   `json:"domain,omitempty"`
	ICP         string   `json:"icp,omitempty"`
	RecordType  string   `json:"record_type,omitempty"`
	RecordValue []string `json:"record_value,omitempty"`

	// ip
	IP           string        `json:"ip,omitempty"`
	BoundDomains []string      `json:"bound_domains,omitempty"`
	OpenPorts    []PortService `json:"open_ports,omitempty"`

	// app
	AppName     string `json:"app_name,omitempty"`
	BundleID    string `json:"bundle_id,omitempty"`
	Category    string `json:"category,omitempty"`
	Description string `json:"description,omitempty"`
	AppICP      string `json:"app_icp,omitempty"`
	CompanyID   *int64 `json:"company_id,omitempty"`

	// service
	URL           string           `json:"url,omitempty"`
	Technologies  []string         `json:"technologies,omitempty"`
	StatusCode    *int             `json:"status_code,omitempty"`
	ContentLength *int64           `json:"content_length,omitempty"`
	PageTitle     string           `json:"page_title,omitempty"`
	FaviconMMH3   string           `json:"favicon_mmh3,omitempty"`
	Auth          []map[string]any `json:"auth,omitempty"`
	ServiceName   string           `json:"service_name,omitempty"`
	ServiceIP     string           `json:"service_ip,omitempty"`
	Port          int              `json:"port,omitempty"`

	// endpoint
	Method string           `json:"method,omitempty"`
	Params []map[string]any `json:"params,omitempty"`
}

// ApplyAssetItem upserts one AssetItem through the typed store methods and
// returns the asset id. It performs no gating of its own: callers that need
// the asset-intercept gate apply it before calling, exactly like the
// insert_assets tool does.
func (s *AssetStore) ApplyAssetItem(it AssetItem, taskID int64) (int64, error) {
	switch strings.TrimSpace(it.Type) {
	case "root_domain":
		return s.UpsertRootDomain(UpsertRootDomainReq{Domain: it.Domain, ICP: it.ICP, TaskID: taskID})
	case "ip":
		return s.UpsertIP(UpsertIPReq{IP: it.IP, BoundDomains: it.BoundDomains, OpenPorts: it.OpenPorts, TaskID: taskID})
	case "subdomain":
		return s.UpsertSubdomain(UpsertSubdomainReq{Domain: it.Domain, RecordType: it.RecordType, RecordValue: it.RecordValue, ICP: it.ICP, TaskID: taskID})
	case "app":
		return s.UpsertApp(UpsertAppReq{Name: it.AppName, BundleID: it.BundleID, Category: it.Category, Description: it.Description, ICP: it.AppICP, CompanyID: it.CompanyID, TaskID: taskID})
	case "service":
		if it.URL != "" {
			svcIP := it.ServiceIP
			if svcIP == "" {
				svcIP = it.IP
			}
			return s.UpsertHTTPService(UpsertHTTPServiceReq{
				URL: it.URL, Technologies: it.Technologies, StatusCode: it.StatusCode,
				ContentLength: it.ContentLength, PageTitle: it.PageTitle, FaviconMMH3: it.FaviconMMH3,
				Auth: it.Auth, IP: svcIP, TaskID: taskID,
			})
		}
		return s.UpsertOtherService(UpsertOtherServiceReq{
			Domain: it.Domain, IP: it.IP, Port: it.Port, ServiceName: it.ServiceName,
			Auth: it.Auth, TaskID: taskID,
		})
	case "endpoint":
		svcIP := it.ServiceIP
		if svcIP == "" {
			svcIP = it.IP
		}
		return s.UpsertEndpoint(UpsertEndpointReq{URL: it.URL, Method: it.Method, Params: it.Params, IP: svcIP, TaskID: taskID})
	default:
		return 0, fmt.Errorf("unknown type: %s", strings.TrimSpace(it.Type))
	}
}
